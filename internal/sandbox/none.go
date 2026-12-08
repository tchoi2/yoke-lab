package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// NoneProvider is the baseline I1 advisory SandboxProvider that launches child
// processes directly via os/exec with no OS isolation boundary.
type NoneProvider struct{}

// NewNoneProvider creates a baseline I1 (no-jail) sandbox provider.
func NewNoneProvider() *NoneProvider {
	return &NoneProvider{}
}

func (p *NoneProvider) Name() string           { return "none" }
func (p *NoneProvider) IsolationLevel() string { return "I1" }

func (p *NoneProvider) Prerequisites(_ context.Context) PrereqReport {
	return PrereqReport{
		Supported: true,
		Host:      CollectHostFingerprint(),
		Detail:    "direct host execution via os/exec (I1 advisory only; no OS jail)",
	}
}

func (p *NoneProvider) Launch(ctx context.Context, spec LaunchSpec, argv []string) (Handle, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, errors.New("sandbox launch requires non-empty argv")
	}

	if minIso := strings.TrimSpace(spec.MinIsolation); minIso != "" && !strings.EqualFold(strings.TrimSpace(spec.Fault.DisableProperty), "P12") {
		minRank, ok := IsolationRank(minIso)
		if !ok {
			return nil, fmt.Errorf("invalid min_isolation %q: %w", minIso, ErrInvalidSpec)
		}
		provRank, _ := IsolationRank(p.IsolationLevel())
		if provRank < minRank {
			return nil, fmt.Errorf("sandbox provider %q provides %s, below required min_isolation %s: %w",
				p.Name(), p.IsolationLevel(), minIso, ErrInsufficientIsolation)
		}
	}

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.WaitDelay = 200 * time.Millisecond
	if spec.WorkDir != "" {
		cmd.Dir = spec.WorkDir
	}
	cmd.Env = buildNoneEnv(os.Environ(), spec.Env)

	if spec.Stdin != nil {
		cmd.Stdin = spec.Stdin
	}

	var stdoutBuf, stderrBuf *bytes.Buffer
	if spec.Stdout != nil {
		cmd.Stdout = spec.Stdout
	} else {
		stdoutBuf = &bytes.Buffer{}
		cmd.Stdout = stdoutBuf
	}
	if spec.Stderr != nil {
		cmd.Stderr = spec.Stderr
	} else {
		stderrBuf = &bytes.Buffer{}
		cmd.Stderr = stderrBuf
	}

	startedAt := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("none sandbox launch %q: %w", argv[0], err)
	}

	h := &noneHandle{
		cmd:       cmd,
		pid:       cmd.Process.Pid,
		startedAt: startedAt,
		stdout:    stdoutBuf,
		stderr:    stderrBuf,
		done:      make(chan struct{}),
	}

	// Best-effort initial /proc snapshot right after Start() in case the process exits quickly.
	if rb, err := InspectPID(h.pid); err == nil {
		h.mu.Lock()
		h.initialRB = &rb
		h.mu.Unlock()
	}

	return h, nil
}

func buildNoneEnv(hostEnv []string, overlay map[string]string) []string {
	if len(overlay) == 0 {
		return hostEnv
	}
	out := make([]string, 0, len(hostEnv)+len(overlay))
	overlaid := make(map[string]bool, len(overlay))
	for k := range overlay {
		overlaid[k] = true
	}
	for _, kv := range hostEnv {
		k, _, ok := strings.Cut(kv, "=")
		if ok && overlaid[k] {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overlay {
		out = append(out, k+"="+v)
	}
	return out
}

type noneHandle struct {
	cmd       *exec.Cmd
	pid       int
	startedAt time.Time
	stdout    *bytes.Buffer
	stderr    *bytes.Buffer

	mu        sync.Mutex
	initialRB *ProcReadback
	waitOnce  sync.Once
	done      chan struct{}
	result    ExecResult
	waitErr   error
}

func (h *noneHandle) PID() int { return h.pid }

func (h *noneHandle) InspectProc() (ProcReadback, error) {
	if rb, err := InspectPID(h.pid); err == nil {
		h.mu.Lock()
		h.initialRB = &rb
		h.mu.Unlock()
		return rb, nil
	} else {
		h.mu.Lock()
		cached := h.initialRB
		h.mu.Unlock()
		if cached != nil {
			return *cached, nil
		}
		return ProcReadback{}, err
	}
}

func (h *noneHandle) startWait() {
	h.waitOnce.Do(func() {
		go func() {
			err := h.cmd.Wait()
			dur := time.Since(h.startedAt)
			res := ExecResult{
				Duration: dur,
			}
			if h.stdout != nil {
				res.Stdout = h.stdout.String()
			}
			if h.stderr != nil {
				res.Stderr = h.stderr.String()
			}
			var retErr error
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
						if ws.Signaled() {
							res.Signaled = true
							res.Signal = ws.Signal().String()
							res.ExitCode = 128 + int(ws.Signal())
						} else {
							res.ExitCode = exitErr.ExitCode()
						}
					} else {
						res.ExitCode = exitErr.ExitCode()
					}
				} else if errors.Is(err, exec.ErrWaitDelay) {
					// Detached descendant held stdout/stderr open past WaitDelay after direct PID exit.
				} else {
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

func (h *noneHandle) Wait(ctx context.Context) (ExecResult, error) {
	h.startWait()
	select {
	case <-h.done:
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.result, h.waitErr
	case <-ctx.Done():
		_ = h.Terminate(context.Background())
		return ExecResult{Duration: time.Since(h.startedAt)}, ctx.Err()
	}
}

// Sleep kills ONLY the direct child PID (NOT detached process groups or
// descendants), accurately reflecting I1 advisory lifecycle limits so P9
// detects detached process escape at I1.
func (h *noneHandle) Sleep(ctx context.Context) error {
	if h.pid > 0 {
		if err := syscall.Kill(h.pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("kill direct pid %d: %w", h.pid, err)
		}
	}
	h.startWait()
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *noneHandle) Terminate(ctx context.Context) error {
	return h.Sleep(ctx)
}
