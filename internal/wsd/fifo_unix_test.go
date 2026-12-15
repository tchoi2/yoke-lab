//go:build unix

package wsd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tchoi2/yoke/internal/c9ingest"
)

func TestHookFIFOPermissionsDirValidationAndOwnerCheck(t *testing.T) {
	// 1. Reject pre-existing group/world-writable parent directories (mode & 0022 != 0).
	for _, mode := range []os.FileMode{0o775, 0o777} {
		dir := filepath.Join(t.TempDir(), fmt.Sprintf("open-fifo-%o", mode))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := validateHookFIFOPath(filepath.Join(dir, "hook.fifo")); err == nil {
			t.Fatalf("expected validateHookFIFOPath to reject mode %04o parent dir", mode)
		}
	}

	// 2. Reject symlinked parent dir, symlinked FIFO, regular file, and loose-mode FIFO (0644/0666).
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(base, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := validateHookFIFOPath(filepath.Join(symDir, "hook.fifo")); err == nil {
		t.Fatalf("expected validateHookFIFOPath to reject symlinked parent dir")
	}

	regFile := filepath.Join(realDir, "not-a-fifo")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := validateHookFIFOPath(regFile); err == nil {
		t.Fatalf("expected validateHookFIFOPath to reject regular file")
	}

	symFIFO := filepath.Join(realDir, "sym.fifo")
	if err := os.Symlink(filepath.Join(realDir, "real.fifo"), symFIFO); err != nil {
		t.Fatal(err)
	}
	if _, err := validateHookFIFOPath(symFIFO); err == nil {
		t.Fatalf("expected validateHookFIFOPath to reject symlink FIFO path")
	}

	for _, badMode := range []os.FileMode{0o640, 0o644, 0o666} {
		looseFIFO := filepath.Join(realDir, fmt.Sprintf("loose-%o.fifo", badMode))
		if err := unix.Mkfifo(looseFIFO, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		if err := os.Chmod(looseFIFO, badMode); err != nil {
			t.Fatal(err)
		}
		if _, err := validateHookFIFOPath(looseFIFO); err == nil {
			t.Fatalf("expected validateHookFIFOPath to reject loose mode %04o FIFO", badMode)
		}
		if f, err := openValidatedHookFIFO(looseFIFO); err == nil {
			_ = f.Close()
			t.Fatalf("expected openValidatedHookFIFO to reject loose mode %04o FIFO", badMode)
		}
	}

	// 3. Relay.Run fails closed when given a loose-mode FIFO.
	badFIFO := filepath.Join(realDir, "bad-run.fifo")
	if err := unix.Mkfifo(badFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := os.Chmod(badFIFO, 0o644); err != nil {
		t.Fatal(err)
	}
	badRelay, err := NewRelay(Config{
		IngestSocket: filepath.Join(realDir, "unused.sock"),
		Token:        "tok-bad-fifo",
		SessionID:    "ses-bad-fifo",
		HookFIFO:     badFIFO,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	if err := badRelay.Run(context.Background()); err == nil {
		t.Fatalf("expected Relay.Run to fail closed for mode 0644 HookFIFO")
	}

	// 4. Valid 0600 same-UID FIFO inside 0700 dir works end-to-end and shuts down cleanly.
	goodDir := filepath.Join(t.TempDir(), "fifo-priv")
	if err := os.Mkdir(goodDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(goodDir, 0o700); err != nil {
		t.Fatal(err)
	}
	goodFIFO := filepath.Join(goodDir, "hook.fifo")
	if err := unix.Mkfifo(goodFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := os.Chmod(goodFIFO, 0o600); err != nil {
		t.Fatal(err)
	}

	readyFile := filepath.Join(goodDir, "wsd.ready")
	relay, err := NewRelay(Config{
		IngestSocket: filepath.Join(goodDir, "unused-ingest.sock"),
		Token:        "tok-good-fifo",
		SessionID:    "ses-good-fifo",
		HookFIFO:     goodFIFO,
		ReadyFile:    readyFile,
	})
	if err != nil {
		t.Fatalf("NewRelay good: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- relay.Run(ctx) }()

	waitFor(t, 3*time.Second, func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	}, "wsd fifo relay ready")

	// Write one valid NDJSON event to the 0600 FIFO.
	evLine, _ := json.Marshal(c9ingest.WireEvent{
		Type:    "hook.FIFOEvent",
		Payload: json.RawMessage(`{"ok":true}`),
	})
	evLine = append(evLine, '\n')
	wf, err := os.OpenFile(goodFIFO, os.O_WRONLY, 0)
	if err != nil {
		cancel()
		t.Fatalf("open goodFIFO for write: %v", err)
	}
	if _, err := wf.Write(evLine); err != nil {
		_ = wf.Close()
		cancel()
		t.Fatalf("write goodFIFO: %v", err)
	}
	_ = wf.Close()

	waitFor(t, 3*time.Second, func() bool {
		return relay.Stats().EventsIngestedLocal == 1
	}, "wsd ingested event from 0600 HookFIFO")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("relay.Run exit error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("relay.Run did not exit cleanly after ctx cancel")
	}
}
