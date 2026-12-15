//go:build unix

package sandboxdriver

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestRetryStartOnETXTBSY(t *testing.T) {
	t.Run("retries_transient_etxtbsy_until_success", func(t *testing.T) {
		attempts := 0
		err := RetryStartOnETXTBSY(context.Background(), func() error {
			attempts++
			if attempts < 4 {
				return &os.PathError{Op: "fork/exec", Path: "/tmp/driver.sh", Err: syscall.ETXTBSY}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("expected eventual success, got %v", err)
		}
		if attempts != 4 {
			t.Fatalf("expected 4 attempts, got %d", attempts)
		}
	})

	t.Run("fails_immediately_on_non_etxtbsy_error", func(t *testing.T) {
		attempts := 0
		want := errors.New("permission denied")
		err := RetryStartOnETXTBSY(context.Background(), func() error {
			attempts++
			return want
		})
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
		if attempts != 1 {
			t.Fatalf("expected 1 attempt for non-ETXTBSY error, got %d", attempts)
		}
	})

	t.Run("honors_context_cancellation", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		err := RetryStartOnETXTBSY(ctx, func() error {
			return syscall.ETXTBSY
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("start_client_survives_concurrent_fork_storm_while_writing_script", func(t *testing.T) {
		// Deliberately hammer concurrent fork/exec in background goroutines while
		// writing and immediately executing shell scripts via StartClient, reproducing
		// the exact Linux write-fd-inherited-across-fork ETXTBSY race.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		stopFork := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stopFork:
						return
					default:
						_ = exec.Command("/bin/true").Run()
					}
				}
			}()
		}
		defer func() {
			close(stopFork)
			wg.Wait()
		}()

		dir := t.TempDir()
		for i := 0; i < 30; i++ {
			scriptPath := filepath.Join(dir, "driver-wrap.sh")
			if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
				t.Fatalf("iter=%d write script: %v", i, err)
			}
			cli, err := StartClient(ctx, ClientConfig{
				Command:          scriptPath,
				DisableKeepalive: true,
			})
			if err != nil {
				t.Fatalf("iter=%d StartClient failed (ETXTBSY must be retried): %v", i, err)
			}
			_ = cli.Close()
		}
	})
}
