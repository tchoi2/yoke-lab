package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func buildFakeDriverBinForProcTest(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}
	return bin
}

func startConnectedFakeProvider(t *testing.T, extraArgs ...string) *Provider {
	t.Helper()
	bin := buildFakeDriverBinForProcTest(t)
	args := append([]string{"--isolation", "I3,I4"}, extraArgs...)
	prov, err := NewProvider(Config{
		DriverBin:                     bin,
		DriverArgs:                    args,
		MinIsolation:                  "I3",
		DisableKeepalive:              true,
		PollInterval:                  5 * time.Second,
		AllowShortKeepaliveForTesting: true,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	if _, err := prov.Connect(context.Background()); err != nil {
		t.Fatalf("Provider.Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = prov.Close()
	})
	return prov
}

func TestProviderOpenProcCapabilityRefusalAndLifecycle(t *testing.T) {
	ctx := context.Background()

	t.Run("capability_disabled_refuses_cleanly", func(t *testing.T) {
		prov := startConnectedFakeProvider(t, "--disable-proc-spawn")
		if prov.SupportsProcSpawn() {
			t.Fatal("expected SupportsProcSpawn()=false when --disable-proc-spawn is set")
		}
		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		if _, err := prov.OpenProc(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
			Argv: []string{"/bin/true"},
		}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("OpenProc without capability: want ErrNotSupported, got %v", err)
		}
	})

	t.Run("multi_mib_binary_roundtrip_stderr_drain_and_signals", func(t *testing.T) {
		prov := startConnectedFakeProvider(t)
		if !prov.SupportsProcSpawn() {
			t.Fatal("expected SupportsProcSpawn()=true on default fake driver")
		}
		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		// 1. Multi-MiB binary-safe round-trip exercising credit-on-consume refill
		// across many windows (InitialCredits=32 KiB, payload=1 MiB).
		ps, err := prov.OpenProc(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
			Argv:           []string{"/bin/sh", "-c", "cat"},
			InitialCredits: 32 * 1024,
		})
		if err != nil {
			t.Fatalf("OpenProc cat: %v", err)
		}
		defer func() { _ = ps.Close() }()

		const payloadSize = 1024 * 1024
		payload := make([]byte, payloadSize)
		for i := range payload {
			payload[i] = byte(i % 251)
		}
		wantSum := sha256.Sum256(payload)

		writeErrCh := make(chan error, 1)
		go func() {
			n, werr := ps.Stdin().Write(payload)
			if werr != nil {
				writeErrCh <- fmt.Errorf("stdin write (%d/%d): %w", n, len(payload), werr)
				return
			}
			if n != len(payload) {
				writeErrCh <- fmt.Errorf("short stdin write: %d != %d", n, len(payload))
				return
			}
			writeErrCh <- ps.Stdin().Close()
		}()

		gotOut, err := io.ReadAll(ps.Stdout())
		if err != nil {
			t.Fatalf("ReadAll stdout: %v", err)
		}
		if werr := <-writeErrCh; werr != nil {
			t.Fatalf("stdin goroutine: %v", werr)
		}
		code, err := ps.Wait()
		if err != nil || code != 0 {
			t.Fatalf("Wait cat: code=%d err=%v", code, err)
		}
		gotSum := sha256.Sum256(gotOut)
		if gotSum != wantSum || len(gotOut) != len(payload) {
			t.Fatalf("binary round-trip mismatch: len=%d/%d sha=%x/%x", len(gotOut), len(payload), gotSum, wantSum)
		}

		// 2. Drain unread stdout/stderr completely even when Read starts AFTER proc.exit.
		fast, err := prov.OpenProc(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
			Argv: []string{"/bin/sh", "-c", "printf 'final-out'; printf 'final-err' >&2; exit 7"},
		})
		if err != nil {
			t.Fatalf("OpenProc fast: %v", err)
		}
		defer func() { _ = fast.Close() }()

		code, err = fast.Wait()
		if err != nil || code != 7 {
			t.Fatalf("Wait fast: code=%d err=%v, want 7,nil", code, err)
		}
		outBytes, err := io.ReadAll(fast.Stdout())
		if err != nil || string(outBytes) != "final-out" {
			t.Fatalf("post-exit stdout drain: got=%q err=%v", string(outBytes), err)
		}
		errBytes, err := io.ReadAll(fast.Stderr())
		if err != nil || string(errBytes) != "final-err" {
			t.Fatalf("post-exit stderr drain: got=%q err=%v", string(errBytes), err)
		}

		// 3. Kill terminates a long-lived process cleanly.
		sleeper, err := prov.OpenProc(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
			Argv: []string{"/bin/sh", "-c", "sleep 30"},
		})
		if err != nil {
			t.Fatalf("OpenProc sleeper: %v", err)
		}
		if err := sleeper.Kill(); err != nil {
			t.Fatalf("sleeper.Kill: %v", err)
		}
		waitDone := make(chan struct{})
		go func() {
			_, _ = sleeper.Wait()
			close(waitDone)
		}()
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for killed sleeper proc")
		}
		_ = sleeper.Close()
	})
}

func TestProcStreamStdinWriteDeadline(t *testing.T) {
	ctx := context.Background()
	prov := startConnectedFakeProvider(t)
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// Hostile process that NEVER reads stdin.
	ps, err := prov.OpenProcWithOptions(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
		Argv: []string{"/bin/sh", "-c", "sleep 30"},
	}, ProcStreamOptions{
		StdinWriteTimeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("OpenProc stalled stdin: %v", err)
	}
	defer func() { _ = ps.Close() }()

	// Write enough data to fill the OS pipe (usually 64 KiB on Linux) so ProcWrite blocks.
	chunk := bytes.Repeat([]byte("S"), 64*1024)
	var writeErr error
	start := time.Now()
	for i := 0; i < 32; i++ {
		if _, err := ps.Stdin().Write(chunk); err != nil {
			writeErr = err
			break
		}
	}
	elapsed := time.Since(start)
	if writeErr == nil {
		t.Fatal("expected Stdin().Write to hit StdinWriteTimeout on unread stdin pipe, but all writes succeeded")
	}
	if !errors.Is(writeErr, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on stalled stdin write, got %v", writeErr)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("stalled stdin write took too long (%v), deadline not enforced", elapsed)
	}

	// Close must tear down cleanly without deadlocking on the blocked server-side write.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- ps.Close()
	}()
	select {
	case cerr := <-closeDone:
		if cerr != nil {
			t.Fatalf("ps.Close after stalled stdin: %v", cerr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ps.Close deadlocked after stalled stdin write")
	}
}

func TestProcStreamCreditRestoreRetryAndPersistentFailure(t *testing.T) {
	ctx := context.Background()
	prov := startConnectedFakeProvider(t)
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	t.Run("transient_failure_restores_and_retries", func(t *testing.T) {
		const totalBytes = 512 * 1024
		var creditCalls atomic.Int32
		cli := prov.Client()
		ps, err := prov.OpenProcWithOptions(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
			Argv:           []string{"/bin/sh", "-c", fmt.Sprintf("head -c %d /dev/zero | tr '\\0' 'R'", totalBytes)},
			InitialCredits: 32 * 1024,
		}, ProcStreamOptions{
			CreditRetryBackoff: 20 * time.Millisecond,
			ProcCreditHook: func(cCtx context.Context, req sandboxdriver.ProcCreditReq) error {
				if creditCalls.Add(1) <= 2 {
					return errors.New("injected transient proc.credit error")
				}
				_, cerr := cli.ProcCredit(cCtx, req)
				return cerr
			},
		})
		if err != nil {
			t.Fatalf("OpenProc transient credit: %v", err)
		}
		defer func() { _ = ps.Close() }()

		got, err := io.ReadAll(ps.Stdout())
		if err != nil {
			t.Fatalf("ReadAll stdout after transient credit errors (credits lost?): %v", err)
		}
		code, err := ps.Wait()
		if err != nil || code != 0 {
			t.Fatalf("Wait after transient credit errors: code=%d err=%v", code, err)
		}
		if len(got) != totalBytes {
			t.Fatalf("stdout len=%d, want %d", len(got), totalBytes)
		}
		if creditCalls.Load() < 3 {
			t.Fatalf("expected ProcCreditHook retries after transient errors, got %d calls", creditCalls.Load())
		}
	})

	t.Run("persistent_failure_tears_down_proc", func(t *testing.T) {
		var creditCalls atomic.Int32
		ps, err := prov.OpenProcWithOptions(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
			Argv:           []string{"/bin/sh", "-c", "head -c 524288 /dev/zero | tr '\\0' 'P'"},
			InitialCredits: 32 * 1024,
		}, ProcStreamOptions{
			CreditRetryBackoff: 15 * time.Millisecond,
			ProcCreditHook: func(_ context.Context, _ sandboxdriver.ProcCreditReq) error {
				creditCalls.Add(1)
				return errors.New("injected persistent proc.credit failure")
			},
		})
		if err != nil {
			t.Fatalf("OpenProc persistent credit: %v", err)
		}
		defer func() { _ = ps.Close() }()

		// Drain enough stdout (>16 KiB) to trigger credit grants; persistent failures
		// must tear down the proc after maxConsecutiveProcCreditErrs instead of hanging.
		buf := make([]byte, 32*1024)
		readDone := make(chan error, 1)
		go func() {
			for {
				_, rerr := ps.Stdout().Read(buf)
				if rerr != nil {
					readDone <- rerr
					return
				}
			}
		}()

		select {
		case rerr := <-readDone:
			if !errors.Is(rerr, ErrProcCreditGrantFailed) {
				t.Fatalf("expected ErrProcCreditGrantFailed from Stdout().Read, got %v", rerr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for proc teardown on persistent proc.credit failure")
		}

		_, werr := ps.Wait()
		if !errors.Is(werr, ErrProcCreditGrantFailed) {
			t.Fatalf("expected Wait() error wrapping ErrProcCreditGrantFailed, got %v", werr)
		}
		if ps.Alive() {
			t.Fatal("expected ProcStream.Alive() == false after persistent credit failure")
		}
		if creditCalls.Load() < maxConsecutiveProcCreditErrs {
			t.Fatalf("expected at least %d credit attempts before teardown, got %d", maxConsecutiveProcCreditErrs, creditCalls.Load())
		}
	})
}

// TestProcStreamHostileFloodCrossSandboxIsolation_WithMutant proves that a hostile
// proc flooding stdout (and stalling stdin) on sandbox A NEVER stalls or drops
// notifications/RPCs for sandbox B's PTY, proc.spawn, or exec on the SAME shared
// remote.Provider / sandboxdriver.Client. The mutant subtest enables the test-only
// blocking onStdout callback and asserts that the exact same isolation probe FAILS.
func TestProcStreamHostileFloodCrossSandboxIsolation_WithMutant(t *testing.T) {
	runProbe := func(t *testing.T, blockingMutant bool) (healthyOK bool, hostileErr error, detail string) {
		t.Helper()
		unsafeBlockingProcStdoutMutantEngaged.Store(0)
		unsafeBlockingProcStdoutMutant.Store(blockingMutant)
		t.Cleanup(func() {
			unsafeBlockingProcStdoutMutant.Store(false)
		})

		ctx := context.Background()
		prov := startConnectedFakeProvider(t)
		cli := prov.Client()

		sbHostile, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox hostile: %v", err)
		}
		sbHealthy, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox healthy: %v", err)
		}

		// Open a healthy PTY on sbHealthy on the SAME shared client.
		ptyResp, err := cli.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
			SandboxID: sbHealthy.SandboxID,
			Cols:      80,
			Rows:      24,
		})
		if err != nil {
			t.Fatalf("PTYOpen healthy: %v", err)
		}
		ptyOutCh := make(chan string, 64)
		unsubPTY := cli.SubscribePTY(ptyResp.PTYID, func(n sandboxdriver.PTYOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				select {
				case ptyOutCh <- string(raw):
				default:
				}
			}
		}, nil, nil)
		defer unsubPTY()

		// Open a healthy ProcStream echo loop on sbHealthy on the SAME shared client.
		healthyProc, err := prov.OpenProc(ctx, sbHealthy.SandboxID, sandboxdriver.ProcSpawnReq{
			Argv: []string{"/bin/sh", "-c", "while IFS= read -r line; do printf 'PONG:%s\\n' \"$line\"; done"},
		})
		if err != nil {
			t.Fatalf("OpenProc healthy: %v", err)
		}
		defer func() { _ = healthyProc.Close() }()

		healthyLineCh := make(chan string, 64)
		go func() {
			buf := make([]byte, 4096)
			var acc strings.Builder
			for {
				n, rerr := healthyProc.Stdout().Read(buf)
				if n > 0 {
					acc.Write(buf[:n])
					for {
						s := acc.String()
						idx := strings.IndexByte(s, '\n')
						if idx < 0 {
							break
						}
						line := s[:idx]
						acc.Reset()
						acc.WriteString(s[idx+1:])
						healthyLineCh <- line
					}
				}
				if rerr != nil {
					return
				}
			}
		}()

		// Spawn hostile proc on sbHostile: floods 512 KiB to stdout immediately while
		// nobody reads hostile.Stdout() (and never reads stdin). With InitialCredits=512 KiB
		// and MaxStdoutBufferBytes=64 KiB, the driver sends 512 KiB of stdout chunks,
		// overflowing the 64 KiB client handoff buffer.
		hostile, err := prov.OpenProcWithOptions(ctx, sbHostile.SandboxID, sandboxdriver.ProcSpawnReq{
			Argv:           []string{"/bin/sh", "-c", "head -c 524288 /dev/zero | tr '\\0' 'F'; sleep 30"},
			InitialCredits: 512 * 1024,
		}, ProcStreamOptions{
			MaxStdoutBufferBytes: 64 * 1024,
			StdinWriteTimeout:    150 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("OpenProc hostile: %v", err)
		}
		defer func() { _ = hostile.Close() }()

		if blockingMutant {
			// Wait until the mutant has ACTUALLY parked the shared notifLoop on the
			// full 64 KiB buffer, then probe. A fixed sleep here was load-sensitive:
			// on a starved host the flood had not yet reached the client when the
			// probes ran, so the probes passed before the block took effect and the
			// mutant survived. The probe assertions and their 1.5 s limits below are
			// unchanged; the deadline here only bounds the setup wait.
			deadline := time.Now().Add(60 * time.Second)
			for unsafeBlockingProcStdoutMutantEngaged.Load() == 0 {
				if time.Now().After(deadline) {
					t.Fatal("mutant never engaged: flood did not reach the client stdout buffer")
				}
				time.Sleep(2 * time.Millisecond)
			}
		}

		if !blockingMutant {
			// In production mode, hostile proc MUST tear down automatically with ErrProcStdoutOverflow.
			waitDone := make(chan error, 1)
			go func() {
				_, werr := hostile.Wait()
				waitDone <- werr
			}()
			select {
			case hostileErr = <-waitDone:
			case <-time.After(5 * time.Second):
				return false, nil, "hostile proc was not torn down after stdout overflow"
			}
		}

		// Probe 1: Healthy PTY responsiveness on sbHealthy.
		if _, err := cli.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
			SandboxID: sbHealthy.SandboxID,
			PTYID:     ptyResp.PTYID,
			DataB64:   base64.StdEncoding.EncodeToString([]byte("echo PTY_ISOLATED_OK\n")),
		}); err != nil {
			return false, hostileErr, fmt.Sprintf("PTYWrite healthy failed: %v", err)
		}
		var ptyAcc strings.Builder
		ptyOK := false
		ptyTimer := time.NewTimer(1500 * time.Millisecond)
		for !ptyOK {
			select {
			case chunk := <-ptyOutCh:
				ptyAcc.WriteString(chunk)
				if strings.Contains(ptyAcc.String(), "PTY_ISOLATED_OK") {
					ptyOK = true
				}
			case <-ptyTimer.C:
				return false, hostileErr, fmt.Sprintf("healthy PTY stalled under hostile flood (got %q)", ptyAcc.String())
			}
		}
		ptyTimer.Stop()

		// Probe 2: Healthy ProcStream on sbHealthy (10 pings, zero drops).
		for i := 0; i < 10; i++ {
			want := fmt.Sprintf("PONG:ping-%d", i)
			if _, err := healthyProc.Stdin().Write([]byte(fmt.Sprintf("ping-%d\n", i))); err != nil {
				return false, hostileErr, fmt.Sprintf("healthy proc stdin write %d: %v", i, err)
			}
			select {
			case got := <-healthyLineCh:
				if got != want {
					return false, hostileErr, fmt.Sprintf("healthy proc ping %d mismatch: got %q want %q", i, got, want)
				}
			case <-time.After(1500 * time.Millisecond):
				return false, hostileErr, fmt.Sprintf("healthy proc stalled on ping %d under hostile flood", i)
			}
		}

		// Probe 3: Healthy exec.run on sbHealthy.
		execResp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
			SandboxID: sbHealthy.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "printf EXEC_ISOLATED_OK"},
			TimeoutMS: 3000,
		})
		if err != nil || execResp.ExitCode != 0 {
			return false, hostileErr, fmt.Sprintf("healthy exec failed: resp=%+v err=%v", execResp, err)
		}
		execOut, _ := base64.StdEncoding.DecodeString(execResp.StdoutB64)
		if string(execOut) != "EXEC_ISOLATED_OK" {
			return false, hostileErr, fmt.Sprintf("healthy exec output=%q, want EXEC_ISOLATED_OK", string(execOut))
		}

		return true, hostileErr, "ok"
	}

	t.Run("normal_nonblocking_isolates_healthy_sandbox", func(t *testing.T) {
		ok, hostileErr, detail := runProbe(t, false)
		if !ok {
			t.Fatalf("cross-sandbox isolation failed in normal mode: %s", detail)
		}
		if !errors.Is(hostileErr, ErrProcStdoutOverflow) {
			t.Fatalf("expected hostile proc Wait() error wrapping ErrProcStdoutOverflow, got %v", hostileErr)
		}
	})

	t.Run("mutant_blocking_callback_caught_by_test", func(t *testing.T) {
		ok, _, detail := runProbe(t, true)
		if ok {
			t.Fatal("MUTANT SURVIVED: blocking onStdout callback did NOT trigger isolation failure")
		}
		t.Logf("mutant caught as expected: %s", detail)
	})
}

func TestProcStreamConcurrentCloseAndWaitRaceFree(t *testing.T) {
	ctx := context.Background()
	prov := startConnectedFakeProvider(t)
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	ps, err := prov.OpenProc(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
		Argv: []string{"/bin/sh", "-c", "sleep 30"},
	})
	if err != nil {
		t.Fatalf("OpenProc: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = ps.Wait()
		}()
		go func() {
			defer wg.Done()
			_ = ps.Close()
		}()
	}
	wg.Wait()
	if ps.Alive() {
		t.Fatal("expected Alive() == false after concurrent Close/Wait")
	}
}

// TestProcStreamCloseKillsStdinStalledProc (K1 / PoC D regression): a process that
// never reads stdin wedges proc.write; ProcStream.Close must still deliver SIGKILL
// promptly and leave zero surviving OS processes.
func TestProcStreamCloseKillsStdinStalledProc(t *testing.T) {
	ctx := context.Background()
	prov := startConnectedFakeProvider(t)
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	ps, err := prov.OpenProcWithOptions(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
		Argv: []string{"/bin/sh", "-c", "printf '%d\\n' \"$$\"; exec sleep 1717"},
	}, ProcStreamOptions{StdinWriteTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatalf("OpenProc: %v", err)
	}

	// Read the child PID before stalling stdin so we can assert exact PID death.
	pidBuf := make([]byte, 64)
	n, err := ps.Stdout().Read(pidBuf)
	if err != nil || n == 0 {
		t.Fatalf("read child pid: n=%d err=%v", n, err)
	}
	pidStr := strings.TrimSpace(string(pidBuf[:n]))
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		t.Fatalf("parse child pid %q: %v", pidStr, err)
	}

	// Wedge stdin with a 1 MiB write that exceeds the OS pipe buffer.
	_, werr := ps.Stdin().Write(make([]byte, 1<<20))
	if werr == nil {
		t.Fatal("expected stdin write to time out on non-reading child")
	}

	start := time.Now()
	if cerr := ps.Close(); cerr != nil {
		t.Fatalf("ProcStream.Close returned error: %v", cerr)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("ProcStream.Close took too long (%v)", elapsed)
	}

	// Verify the exact PID is gone (reaped) and no sleep 1717 process survives.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if kerr := syscall.Kill(pid, 0); errors.Is(kerr, syscall.ESRCH) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if kerr := syscall.Kill(pid, 0); !errors.Is(kerr, syscall.ESRCH) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("K1 regression: stdin-stalled process pid=%d survived ProcStream.Close (kill -0 err=%v)", pid, kerr)
	}
	if out, _ := exec.Command("pgrep", "-f", "^sleep 1717$").Output(); len(strings.TrimSpace(string(out))) > 0 {
		t.Fatalf("K1 regression: sleep 1717 survived ProcStream.Close: pids=%q", strings.TrimSpace(string(out)))
	}
}

// TestProcStreamHonestSmallLinesWithinCreditWindow (S1 / PoC A regression): an honest
// process writing 2,000 small lines (~20 KiB, well inside the 256 KiB credit window)
// must NEVER be killed with ErrProcStdoutOverflow when the reader pauses briefly.
func TestProcStreamHonestSmallLinesWithinCreditWindow(t *testing.T) {
	ctx := context.Background()
	prov := startConnectedFakeProvider(t)
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	const wantLines = 2000
	ps, err := prov.OpenProc(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
		Argv: []string{"/bin/sh", "-c", fmt.Sprintf("i=0; while [ $i -lt %d ]; do printf '{\"line\":%%d}\\n' \"$i\"; i=$((i+1)); done", wantLines)},
	})
	if err != nil {
		t.Fatalf("OpenProc: %v", err)
	}
	defer func() { _ = ps.Close() }()

	// Simulate a slow consumer (e.g. Mode B event pipeline paused briefly).
	time.Sleep(1500 * time.Millisecond)

	raw, rerr := io.ReadAll(ps.Stdout())
	code, werr := ps.Wait()
	if rerr != nil {
		t.Fatalf("S1 regression: ReadAll failed on honest small-line stream: %v (read %d bytes)", rerr, len(raw))
	}
	if werr != nil || code != 0 {
		t.Fatalf("S1 regression: Wait failed: code=%d err=%v (read %d bytes)", code, werr, len(raw))
	}
	if gotLines := strings.Count(string(raw), "\n"); gotLines != wantLines {
		t.Fatalf("line count=%d, want %d", gotLines, wantLines)
	}
}

// TestProcStreamSigintPreservesStdout (S2 / PoC B regression): delivering SIGINT
// to a process that traps INT must NOT stop stdout forwarding.
func TestProcStreamSigintPreservesStdout(t *testing.T) {
	ctx := context.Background()
	prov := startConnectedFakeProvider(t)
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	ps, err := prov.OpenProc(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
		Argv: []string{"/bin/sh", "-c", "trap 'echo GOT_INT' INT; echo READY; while :; do if IFS= read -r l; then echo ECHO:$l; [ \"$l\" = after ] && exit 0; fi; done"},
	})
	if err != nil {
		t.Fatalf("OpenProc: %v", err)
	}
	defer func() { _ = ps.Close() }()

	readyCh := make(chan struct{})
	outCh := make(chan string, 1)
	go func() {
		var acc strings.Builder
		var readyOnce sync.Once
		buf := make([]byte, 4096)
		for {
			n, rerr := ps.Stdout().Read(buf)
			if n > 0 {
				acc.Write(buf[:n])
				if strings.Contains(acc.String(), "READY") {
					readyOnce.Do(func() { close(readyCh) })
				}
				if strings.Contains(acc.String(), "ECHO:after") {
					outCh <- acc.String()
					return
				}
			}
			if rerr != nil {
				outCh <- acc.String()
				return
			}
		}
	}()

	select {
	case <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for READY")
	}

	if err := ps.Signal("SIGINT"); err != nil {
		t.Fatalf("Signal(SIGINT): %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := ps.Stdin().Write([]byte("after\n")); err != nil {
		t.Fatalf("Stdin.Write after SIGINT: %v", err)
	}

	select {
	case got := <-outCh:
		code, werr := ps.Wait()
		if !strings.Contains(got, "ECHO:after") {
			t.Fatalf("S2 regression: stdout lost after SIGINT: got=%q code=%d err=%v", got, code, werr)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("S2 regression: timed out waiting for stdout after SIGINT (alive=%v)", ps.Alive())
	}
}

// TestProcStreamCreditNotFoundAtExitDrainsTail verifies that a benign ErrNotFound
// from proc.credit after process exit does NOT abort unread stdout tail bytes.
func TestProcStreamCreditNotFoundAtExitDrainsTail(t *testing.T) {
	ctx := context.Background()
	prov := startConnectedFakeProvider(t)
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	const totalBytes = 24 * 1024
	ps, err := prov.OpenProcWithOptions(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{
		Argv:           []string{"/bin/sh", "-c", fmt.Sprintf("head -c %d /dev/zero | tr '\\0' 'T'", totalBytes)},
		InitialCredits: 32 * 1024,
	}, ProcStreamOptions{
		ProcCreditHook: func(_ context.Context, _ sandboxdriver.ProcCreditReq) error {
			return fmt.Errorf("proc already exited: %w", sandboxdriver.ErrNotFound)
		},
	})
	if err != nil {
		t.Fatalf("OpenProc: %v", err)
	}
	defer func() { _ = ps.Close() }()

	// Wait for exit before reading so the tail is buffered while Read triggers ProcCredit -> ErrNotFound.
	code, werr := ps.Wait()
	if werr != nil || code != 0 {
		t.Fatalf("Wait: code=%d err=%v", code, werr)
	}
	got, rerr := io.ReadAll(ps.Stdout())
	if rerr != nil {
		t.Fatalf("ReadAll tail aborted on benign ErrNotFound from proc.credit: %v", rerr)
	}
	if len(got) != totalBytes {
		t.Fatalf("tail len=%d, want %d", len(got), totalBytes)
	}
}
