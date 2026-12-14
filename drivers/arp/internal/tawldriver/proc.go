package tawldriver

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	sandboxv1 "github.com/scaleapi/agent-resource-plane/packages/sandboxd-client-go/gen/sandbox/v1"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

const (
	procIDHexBytes          = 4
	procReadChunkBytes      = 32 * 1024
	procWriteChunkBytes     = 64 * 1024
	procWriteTimeout        = 10 * time.Second
	procStartTimeout        = 30 * time.Second
	procKillSignalBudget    = 3 * time.Second
	procTeardownGrace       = 250 * time.Millisecond
	procTeardownBudget      = 3 * time.Second
	procCloseStdinTimeout   = 10 * time.Second
	procStartCancelKillWait = 3 * time.Second
)

// Unexported test hook to override procStartTimeout in unit tests (0 = default 30s).
var testProcStartTimeoutOverride atomic.Int64

type trackedProc struct {
	id        string
	sandboxID string
	sb        *trackedSandbox
	pid       uint32
	cancel    context.CancelFunc
	done      chan struct{}
	exited    atomic.Bool
	closeOnce sync.Once

	stdinMu     sync.Mutex
	stdinClosed atomic.Bool
	stdinCtx    context.Context
	stdinCancel context.CancelFunc

	credMu   sync.Mutex
	credCond *sync.Cond
	credits  int
	stopRead bool
}

// ProcSpawn starts a long-lived, binary-safe, non-PTY process directly through
// dp.Clients().Process (Connect Start stream with Pty: false) with per-process
// credit-window stdout flow control, bounded stderr, and clean teardown.
func (d *ARPDriver) ProcSpawn(ctx context.Context, req sandboxdriver.ProcSpawnReq, notify sandboxdriver.ProcNotifier) (sandboxdriver.ProcSpawnResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.ProcSpawnResp{}, err
	}
	if notify == nil {
		return sandboxdriver.ProcSpawnResp{}, errors.New("proc.spawn requires a notification sink")
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: argv must be non-empty", sandboxdriver.ErrInvalidParams)
	}
	if req.InitialCredits < 0 {
		return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: initial_credits must be non-negative", sandboxdriver.ErrInvalidParams)
	}
	initialCredits := req.InitialCredits
	if initialCredits == 0 {
		initialCredits = sandboxdriver.DefaultProcInitialCredits
	}
	if initialCredits > sandboxdriver.MaxProcCreditWindowBytes {
		return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: initial_credits %d exceeds max %d",
			sandboxdriver.ErrLimitExceeded, initialCredits, sandboxdriver.MaxProcCreditWindowBytes)
	}

	_, absCwd, err := d.resolveContainedPath(ctx, sb, req.WorkDir, true, false)
	if err != nil {
		return sandboxdriver.ProcSpawnResp{}, err
	}
	callerEnv, err := PrepareSandboxEnv(req.Env, d.cfg.RejectSecretEnv)
	if err != nil {
		return sandboxdriver.ProcSpawnResp{}, err
	}
	mergedEnv := ensureGitTerminalPromptDisabled(mergeStringMaps(sb.createEnv, callerEnv))

	if err := ctx.Err(); err != nil {
		return sandboxdriver.ProcSpawnResp{}, err
	}

	startTimeout := procStartTimeout
	if ov := time.Duration(testProcStartTimeoutOverride.Load()); ov > 0 {
		startTimeout = ov
	}
	startCtx, startCancel := context.WithTimeout(ctx, startTimeout)
	defer startCancel()

	procID := fmt.Sprintf("proc-%d-%s", d.procSeq.Add(1), randomHex(procIDHexBytes))
	procCtx, procCancel := context.WithCancel(context.Background())

	// Bound Process.Start (waiting for HTTP response headers) by startCtx, giving an
	// in-flight StartEvent up to procStartCancelKillWait so a started remote PID
	// can be SIGKILLed rather than orphaned.
	openDone := make(chan struct{})
	openWatchExited := make(chan struct{})
	go func() {
		defer close(openWatchExited)
		select {
		case <-startCtx.Done():
			t := time.NewTimer(procStartCancelKillWait)
			select {
			case <-openDone:
				t.Stop()
			case <-t.C:
				procCancel()
			}
		case <-openDone:
		}
	}()
	stopOpenWatch := func() {
		close(openDone)
		<-openWatchExited
	}

	stream, err := sb.dp.Clients().Process.Start(procCtx, connect.NewRequest(&sandboxv1.StartRequest{
		Command:    req.Argv,
		Env:        mergedEnv,
		WorkingDir: absCwd,
		Pty:        false,
	}))
	stopOpenWatch()
	if err != nil {
		procCancel()
		if startCtx.Err() != nil {
			if errors.Is(startCtx.Err(), context.DeadlineExceeded) {
				return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: proc.spawn start timed out", sandboxdriver.ErrTimeout)
			}
			return sandboxdriver.ProcSpawnResp{}, startCtx.Err()
		}
		return sandboxdriver.ProcSpawnResp{}, mapConnectError(err)
	}

	type startOutcome struct {
		pid   uint32
		endEv *sandboxv1.EndEvent
		err   error
	}
	type bufferedData struct {
		src  sandboxv1.DataEvent_Source
		data []byte
	}

	// Decouple stdinCtx from procCtx so natural process exit (which cancels
	// procCtx and closes the Start stream) NEVER cancels an in-flight SendInput
	// whose bytes were already delivered. stdinCancel is invoked strictly on
	// explicit ProcCloseStdin, ProcKill(SIGKILL), teardown (tp.close), or
	// pre-commit start failure.
	stdinCtx, stdinCancel := context.WithCancel(context.Background())
	tp := &trackedProc{
		id:          procID,
		sandboxID:   sb.id,
		sb:          sb,
		cancel:      procCancel,
		done:        make(chan struct{}),
		stdinCtx:    stdinCtx,
		stdinCancel: stdinCancel,
		credits:     initialCredits,
	}
	tp.credCond = sync.NewCond(&tp.credMu)

	startCh := make(chan startOutcome, 1)
	deliverCh := make(chan struct{})
	abortCh := make(chan struct{})
	earlyLimit := initialCredits + sandboxdriver.MaxProcStderrBytes

	// Single goroutine owns the Connect stream from StartEvent through EOF.
	go func() {
		defer close(tp.done)
		defer func() {
			tp.stdinClosed.Store(true)
			procCancel()
			_ = stream.Close()
		}()

		var early []bufferedData
		earlyBytes := 0
		started := false
		for stream.Receive() {
			ev := stream.Msg()
			switch e := ev.Event.(type) {
			case *sandboxv1.ProcessEvent_Start:
				startCh <- startOutcome{pid: e.Start.GetPid()}
				started = true
			case *sandboxv1.ProcessEvent_Data:
				if len(e.Data.Data) > 0 {
					earlyBytes += len(e.Data.Data)
					if earlyBytes > earlyLimit {
						startCh <- startOutcome{err: fmt.Errorf("%w: pre-start proc output exceeded %d bytes", sandboxdriver.ErrLimitExceeded, earlyLimit)}
						return
					}
					early = append(early, bufferedData{
						src:  e.Data.Source,
						data: append([]byte(nil), e.Data.Data...),
					})
				}
			case *sandboxv1.ProcessEvent_End:
				startCh <- startOutcome{endEv: e.End}
				return
			}
			if started {
				break
			}
		}

		if !started {
			serr := stream.Err()
			if serr == nil {
				serr = errors.New("proc stream closed before start event")
			}
			startCh <- startOutcome{err: serr}
			return
		}

		// Wait until ProcSpawn commits to returning procID (or aborts on ctx.Done).
		select {
		case <-deliverCh:
		case <-abortCh:
			return
		}

		var (
			stdoutSeq     uint64
			stderrSeq     uint64
			stderrEmitted int
			exitSent      bool
		)

		emitData := func(src sandboxv1.DataEvent_Source, data []byte) {
			if len(data) == 0 {
				return
			}
			if src == sandboxv1.DataEvent_STDERR {
				if stderrEmitted >= sandboxdriver.MaxProcStderrBytes {
					return
				}
				rem := sandboxdriver.MaxProcStderrBytes - stderrEmitted
				if len(data) > rem {
					data = data[:rem]
				}
				stderrEmitted += len(data)
				stderrSeq++
				_ = notify.NotifyProcStderr(sandboxdriver.ProcOutputNotif{
					SandboxID: sb.id,
					ProcID:    procID,
					Seq:       stderrSeq,
					DataB64:   base64.StdEncoding.EncodeToString(data),
				})
				return
			}

			pending := data
			for len(pending) > 0 {
				tp.credMu.Lock()
				for tp.credits <= 0 && !tp.stopRead {
					tp.credCond.Wait()
				}
				if tp.stopRead {
					tp.credMu.Unlock()
					return
				}
				take := len(pending)
				if take > tp.credits {
					take = tp.credits
				}
				if take > procReadChunkBytes {
					take = procReadChunkBytes
				}
				tp.credits -= take
				tp.credMu.Unlock()

				stdoutSeq++
				_ = notify.NotifyProcStdout(sandboxdriver.ProcOutputNotif{
					SandboxID: sb.id,
					ProcID:    procID,
					Seq:       stdoutSeq,
					DataB64:   base64.StdEncoding.EncodeToString(pending[:take]),
				})
				pending = pending[take:]
			}
		}

		for _, item := range early {
			emitData(item.src, item.data)
		}

		for {
			// Pause reading from sandboxd whenever stdout credits are exhausted so
			// HTTP/2 stream flow control propagates backpressure to the remote process.
			tp.credMu.Lock()
			for tp.credits <= 0 && !tp.stopRead {
				tp.credCond.Wait()
			}
			tp.credMu.Unlock()

			if !stream.Receive() {
				break
			}
			ev := stream.Msg()
			switch e := ev.Event.(type) {
			case *sandboxv1.ProcessEvent_Data:
				emitData(e.Data.Source, e.Data.Data)
			case *sandboxv1.ProcessEvent_End:
				if !exitSent {
					exitSent = true
					tp.exited.Store(true)
					d.removeTrackedProc(sb, procID, tp)
					_ = notify.NotifyProcExit(sandboxdriver.ProcExitNotif{
						SandboxID: sb.id,
						ProcID:    procID,
						ExitCode:  int(e.End.ExitCode),
						Error:     e.End.Error,
					})
				}
			}
		}

		if !exitSent {
			d.removeTrackedProc(sb, procID, tp)
			exitErr := ""
			if serr := stream.Err(); serr != nil && !errors.Is(serr, context.Canceled) {
				exitErr = serr.Error()
			}
			_ = notify.NotifyProcExit(sandboxdriver.ProcExitNotif{
				SandboxID: sb.id,
				ProcID:    procID,
				ExitCode:  -1,
				Error:     exitErr,
			})
		}
	}()

	killOrphan := func(pid uint32) {
		if pid == 0 {
			return
		}
		killCtx, kcancel := context.WithTimeout(context.Background(), procKillSignalBudget)
		_, _ = sb.dp.Clients().Process.SendSignal(killCtx, connect.NewRequest(&sandboxv1.SendSignalRequest{
			Pid:    pid,
			Signal: sandboxv1.Signal_SIGNAL_SIGKILL,
		}))
		kcancel()
	}

	var sr startOutcome
	select {
	case sr = <-startCh:
	case <-startCtx.Done():
		close(abortCh)
		waitTimer := time.NewTimer(procStartCancelKillWait)
		select {
		case sr = <-startCh:
			waitTimer.Stop()
		case <-waitTimer.C:
		}
		procCancel()
		<-tp.done
		if sr.pid == 0 {
			select {
			case drained := <-startCh:
				sr = drained
			default:
			}
		}
		killOrphan(sr.pid)
		stdinCancel()
		if errors.Is(startCtx.Err(), context.DeadlineExceeded) {
			return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: proc.spawn timed out waiting for start event", sandboxdriver.ErrTimeout)
		}
		return sandboxdriver.ProcSpawnResp{}, startCtx.Err()
	}

	if startCtx.Err() != nil {
		close(abortCh)
		procCancel()
		<-tp.done
		killOrphan(sr.pid)
		stdinCancel()
		if errors.Is(startCtx.Err(), context.DeadlineExceeded) {
			return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: proc.spawn timed out waiting for start event", sandboxdriver.ErrTimeout)
		}
		return sandboxdriver.ProcSpawnResp{}, startCtx.Err()
	}
	if sr.err != nil {
		close(abortCh)
		<-tp.done
		stdinCancel()
		if errors.Is(sr.err, sandboxdriver.ErrLimitExceeded) {
			return sandboxdriver.ProcSpawnResp{}, sr.err
		}
		return sandboxdriver.ProcSpawnResp{}, mapConnectError(sr.err)
	}
	if sr.endEv != nil {
		close(abortCh)
		<-tp.done
		stdinCancel()
		msg := sr.endEv.Error
		if msg == "" {
			msg = fmt.Sprintf("proc exited immediately with code %d", sr.endEv.ExitCode)
		}
		return sandboxdriver.ProcSpawnResp{}, errors.New(msg)
	}

	tp.pid = sr.pid
	sb.procMu.Lock()
	if sb.procs == nil {
		sb.procs = make(map[string]*trackedProc)
	}
	sb.procs[procID] = tp
	sb.procMu.Unlock()
	close(deliverCh)

	return sandboxdriver.ProcSpawnResp{ProcID: procID}, nil
}

// ProcWrite writes decoded binary bytes to a spawned process's stdin via Process.SendInput
// with a bounded driver-side write deadline and cancellation when stdin is closed or the
// process is SIGKILLed.
func (d *ARPDriver) ProcWrite(ctx context.Context, req sandboxdriver.ProcWriteReq) (sandboxdriver.ProcWriteResp, error) {
	sb, tp, err := d.lookupProc(req.SandboxID, req.ProcID)
	if err != nil {
		return sandboxdriver.ProcWriteResp{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: invalid data_b64: %v", sandboxdriver.ErrInvalidParams, err)
	}
	if tp.exited.Load() {
		return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: proc %q exited", sandboxdriver.ErrNotFound, req.ProcID)
	}
	if tp.stdinClosed.Load() {
		return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: stdin already closed for proc %q", sandboxdriver.ErrInvalidParams, req.ProcID)
	}
	tp.stdinMu.Lock()
	defer tp.stdinMu.Unlock()
	if tp.exited.Load() {
		return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: proc %q exited", sandboxdriver.ErrNotFound, req.ProcID)
	}
	if tp.stdinClosed.Load() {
		return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: stdin already closed for proc %q", sandboxdriver.ErrInvalidParams, req.ProcID)
	}
	writeCtx, writeCancel := context.WithTimeout(ctx, procWriteTimeout)
	defer writeCancel()
	stopCancel := context.AfterFunc(tp.stdinCtx, writeCancel)
	defer stopCancel()

	for off := 0; off < len(raw); off += procWriteChunkBytes {
		end := min(off+procWriteChunkBytes, len(raw))
		if _, err := sb.dp.Clients().Process.SendInput(writeCtx, connect.NewRequest(&sandboxv1.SendInputRequest{
			Pid:  tp.pid,
			Data: raw[off:end],
		})); err != nil {
			if errors.Is(writeCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: proc.write timed out", sandboxdriver.ErrTimeout)
			}
			return sandboxdriver.ProcWriteResp{}, mapConnectError(err)
		}
	}
	return sandboxdriver.ProcWriteResp{BytesWritten: len(raw)}, nil
}

// ProcCloseStdin idempotently closes stdin on a spawned process via Process.CloseStdin
// without queuing behind any stalled ProcWrite.
func (d *ARPDriver) ProcCloseStdin(ctx context.Context, req sandboxdriver.ProcCloseStdinReq) (sandboxdriver.ProcCloseStdinResp, error) {
	sb, tp, err := d.lookupProc(req.SandboxID, req.ProcID)
	if err != nil {
		return sandboxdriver.ProcCloseStdinResp{}, err
	}
	if tp.stdinClosed.Swap(true) {
		return sandboxdriver.ProcCloseStdinResp{}, nil
	}
	tp.stdinCancel()
	closeCtx, cancel := context.WithTimeout(ctx, procCloseStdinTimeout)
	defer cancel()
	if _, err := sb.dp.Clients().Process.CloseStdin(closeCtx, connect.NewRequest(&sandboxv1.CloseStdinRequest{
		Pid: tp.pid,
	})); err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound || tp.exited.Load() {
			return sandboxdriver.ProcCloseStdinResp{}, nil
		}
		return sandboxdriver.ProcCloseStdinResp{}, mapConnectError(err)
	}
	return sandboxdriver.ProcCloseStdinResp{}, nil
}

// ProcKill sends a signal to a spawned process via Process.SendSignal.
// SIGINT and SIGTERM preserve stdout/stderr forwarding until the process exits;
// SIGKILL immediately stops stdout forwarding and cancels in-flight stdin writes.
func (d *ARPDriver) ProcKill(ctx context.Context, req sandboxdriver.ProcKillReq) (sandboxdriver.ProcKillResp, error) {
	sigName, err := sandboxdriver.NormalizeProcSignal(req.Signal)
	if err != nil {
		return sandboxdriver.ProcKillResp{}, err
	}
	sb, tp, err := d.lookupProc(req.SandboxID, req.ProcID)
	if err != nil {
		return sandboxdriver.ProcKillResp{}, err
	}
	sig := sandboxv1.Signal_SIGNAL_SIGTERM
	switch sigName {
	case "SIGKILL":
		sig = sandboxv1.Signal_SIGNAL_SIGKILL
	case "SIGINT":
		sig = sandboxv1.Signal_SIGNAL_SIGINT
	}

	if sigName == "SIGKILL" {
		tp.credMu.Lock()
		tp.stopRead = true
		tp.credCond.Broadcast()
		tp.credMu.Unlock()
		tp.stdinClosed.Store(true)
		tp.stdinCancel()
	}

	if !tp.exited.Load() {
		sigCtx, cancel := context.WithTimeout(ctx, procKillSignalBudget)
		defer cancel()
		if _, err := sb.dp.Clients().Process.SendSignal(sigCtx, connect.NewRequest(&sandboxv1.SendSignalRequest{
			Pid:    tp.pid,
			Signal: sig,
		})); err != nil && connect.CodeOf(err) != connect.CodeNotFound {
			return sandboxdriver.ProcKillResp{}, mapConnectError(err)
		}
	}
	return sandboxdriver.ProcKillResp{}, nil
}

// ProcCredit grants additional stdout flow-control credit bytes to a spawned process.
func (d *ARPDriver) ProcCredit(_ context.Context, req sandboxdriver.ProcCreditReq) (sandboxdriver.ProcCreditResp, error) {
	if req.Bytes <= 0 {
		return sandboxdriver.ProcCreditResp{}, fmt.Errorf("%w: bytes must be positive", sandboxdriver.ErrInvalidParams)
	}
	_, tp, err := d.lookupProc(req.SandboxID, req.ProcID)
	if err != nil {
		return sandboxdriver.ProcCreditResp{}, err
	}
	tp.credMu.Lock()
	if tp.credits > sandboxdriver.MaxProcCreditWindowBytes-req.Bytes {
		tp.credMu.Unlock()
		return sandboxdriver.ProcCreditResp{}, fmt.Errorf("%w: credit window exceeds max %d bytes",
			sandboxdriver.ErrLimitExceeded, sandboxdriver.MaxProcCreditWindowBytes)
	}
	tp.credits += req.Bytes
	window := tp.credits
	tp.credCond.Broadcast()
	tp.credMu.Unlock()
	return sandboxdriver.ProcCreditResp{WindowBytes: window}, nil
}

func (d *ARPDriver) lookupProc(sandboxID, procID string) (*trackedSandbox, *trackedProc, error) {
	sb, err := d.lookupSandbox(sandboxID)
	if err != nil {
		return nil, nil, err
	}
	sb.procMu.Lock()
	tp, ok := sb.procs[procID]
	sb.procMu.Unlock()
	if !ok {
		return nil, nil, fmt.Errorf("%w: proc %q", sandboxdriver.ErrNotFound, procID)
	}
	return sb, tp, nil
}

func (d *ARPDriver) removeTrackedProc(sb *trackedSandbox, procID string, expected *trackedProc) {
	sb.procMu.Lock()
	if sb.procs[procID] == expected {
		delete(sb.procs, procID)
	}
	sb.procMu.Unlock()
}

func (d *ARPDriver) closeAllSandboxProcs(sb *trackedSandbox) {
	sb.procMu.Lock()
	procs := make([]*trackedProc, 0, len(sb.procs))
	for id, tp := range sb.procs {
		procs = append(procs, tp)
		delete(sb.procs, id)
	}
	sb.procMu.Unlock()
	if len(procs) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), procTeardownBudget)
	defer cancel()

	var wg sync.WaitGroup
	for _, tp := range procs {
		wg.Add(1)
		go func(p *trackedProc) {
			defer wg.Done()
			p.close(ctx, procTeardownGrace)
		}(tp)
	}
	wg.Wait()
}

// close idempotently terminates a tracked process using SIGTERM -> grace -> SIGKILL
// and cancels the Connect stream (matching scalesandbox.PTY.Close teardown semantics).
func (tp *trackedProc) close(ctx context.Context, grace time.Duration) {
	if grace <= 0 {
		grace = procTeardownGrace
	}
	tp.closeOnce.Do(func() {
		tp.credMu.Lock()
		tp.stopRead = true
		tp.credCond.Broadcast()
		tp.credMu.Unlock()
		tp.stdinClosed.Store(true)
		if tp.stdinCancel != nil {
			tp.stdinCancel()
		}

		if !tp.exited.Load() && tp.pid != 0 {
			sigBase := ctx
			if sigBase == nil || sigBase.Err() != nil {
				sigBase = context.Background()
			}
			sigCtx, cancel := context.WithTimeout(sigBase, procKillSignalBudget)
			_, _ = tp.sb.dp.Clients().Process.SendSignal(sigCtx, connect.NewRequest(&sandboxv1.SendSignalRequest{
				Pid:    tp.pid,
				Signal: sandboxv1.Signal_SIGNAL_SIGTERM,
			}))
			cancel()

			timer := time.NewTimer(grace)
			select {
			case <-tp.done:
				timer.Stop()
			case <-timer.C:
			case <-sigBase.Done():
				timer.Stop()
			}

			if !tp.exited.Load() {
				killBase := sigBase
				if killBase.Err() != nil {
					killBase = context.Background()
				}
				killCtx, kcancel := context.WithTimeout(killBase, procKillSignalBudget)
				_, _ = tp.sb.dp.Clients().Process.SendSignal(killCtx, connect.NewRequest(&sandboxv1.SendSignalRequest{
					Pid:    tp.pid,
					Signal: sandboxv1.Signal_SIGNAL_SIGKILL,
				}))
				kcancel()

				killTimer := time.NewTimer(grace)
				select {
				case <-tp.done:
					killTimer.Stop()
				case <-killTimer.C:
				}
			}
		}

		tp.cancel()
		finalTimer := time.NewTimer(grace)
		select {
		case <-tp.done:
			finalTimer.Stop()
		case <-finalTimer.C:
		}
	})
}
