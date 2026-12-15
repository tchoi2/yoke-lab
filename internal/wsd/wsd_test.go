package wsd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/c9ingest"
)

type captureRecorder struct {
	mu     sync.Mutex
	events []adapter.Event
}

func (c *captureRecorder) RecordC9Event(_ context.Context, ev adapter.Event) error {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
	return nil
}

func (c *captureRecorder) Events() []adapter.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]adapter.Event, len(c.events))
	copy(out, c.events)
	return out
}

func TestOutboxBoundsPersistenceAndOverflow(t *testing.T) {
	dir := t.TempDir()
	obPath := filepath.Join(dir, "outbox.ndjson")

	ob, err := NewOutbox(OutboxConfig{
		Path:          obPath,
		MaxEntries:    4,
		MaxTotalBytes: 2048,
		MaxEntryBytes: 512,
	})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	// Oversized single event payload is truncated with 25% head + 75% tail preview.
	hugePayload, _ := json.Marshal(map[string]any{"output": strings.Repeat("A", 1024) + strings.Repeat("Z", 1024)})
	seq1, err := ob.Append(c9ingest.WireEvent{
		Type:    "hook.PostToolUse",
		Payload: hugePayload,
	})
	if err != nil || seq1 != 1 {
		t.Fatalf("Append oversized: seq=%d err=%v", seq1, err)
	}
	batch := ob.PeekBatch(10, 4096)
	if len(batch) != 1 || !strings.Contains(string(batch[0].Payload), `"truncated":true`) {
		t.Fatalf("expected truncated oversized event, got %+v", batch)
	}

	// Spam 10 more events -> bounded to MaxEntries=4, oldest evicted.
	for i := 0; i < 10; i++ {
		if _, err := ob.Append(c9ingest.WireEvent{
			Type:    fmt.Sprintf("hook.Event%d", i),
			Payload: json.RawMessage(`{"n":1}`),
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	st := ob.Stats()
	if st.Pending != 4 || st.DroppedOverflow != 7 || st.NextSeq != 12 {
		t.Fatalf("unexpected overflow stats: %+v", st)
	}
	if fi, err := os.Stat(obPath); err != nil || fi.Mode().Perm() != 0o600 || fi.Size() > 4096 {
		t.Fatalf("outbox file stat=%v err=%v", fi, err)
	}

	// Ack through seq=9 -> leaves seq 10, 11.
	if err := ob.Ack(9); err != nil {
		t.Fatalf("Ack(9): %v", err)
	}
	relayID := ob.RelaySessionID()

	// Re-open from disk and confirm RelaySessionID, AckedSeq, NextSeq, and unacked entries survive restart!
	reopened, err := NewOutbox(OutboxConfig{
		Path:          obPath,
		MaxEntries:    4,
		MaxTotalBytes: 2048,
		MaxEntryBytes: 512,
	})
	if err != nil {
		t.Fatalf("reopen NewOutbox: %v", err)
	}
	rst := reopened.Stats()
	if rst.RelaySessionID != relayID || rst.AckedSeq != 9 || rst.NextSeq != 12 || rst.Pending != 2 {
		t.Fatalf("reopened stats mismatch: %+v (want relay=%s acked=9 next=12 pending=2)", rst, relayID)
	}
	rem := reopened.PeekBatch(10, 4096)
	if len(rem) != 2 || rem[0].Seq != 10 || rem[1].Seq != 11 {
		t.Fatalf("unexpected reopened pending entries: %+v", rem)
	}
}

func TestRelayDisconnectReconnectRetryAndKeepalive(t *testing.T) {
	dir := t.TempDir()
	ingestSock := filepath.Join(dir, "s", "ingest.sock")
	hookSock := filepath.Join(dir, "h", "hook.sock")
	outboxPath := filepath.Join(dir, "outbox.ndjson")
	readyFile := filepath.Join(dir, "wsd.ready")

	rec := &captureRecorder{}
	tokens := c9ingest.NewTokenRegistry()
	tok, err := tokens.Issue("ws-retry", "ses-retry", "agt-retry")
	if err != nil {
		t.Fatal(err)
	}

	srv1 := c9ingest.NewServer(c9ingest.Config{
		SocketPath: ingestSock,
		Tokens:     tokens,
		Recorder:   rec,
	})
	if err := srv1.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket srv1: %v", err)
	}

	relay, err := NewRelay(Config{
		IngestSocket:      ingestSock,
		Token:             tok,
		SessionID:         "ses-retry",
		HookSocket:        hookSock,
		OutboxPath:        outboxPath,
		FlushInterval:     25 * time.Millisecond,
		KeepaliveInterval: 40 * time.Millisecond,
		RetryBaseDelay:    25 * time.Millisecond,
		RetryMaxDelay:     100 * time.Millisecond,
		ReadyFile:         readyFile,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	var runErr error
	go func() {
		defer close(runDone)
		runErr = relay.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})

	// Wait for hook socket ready.
	waitFor(t, 3*time.Second, func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	}, "wsd ready file")

	// 1. Emit event 1 (claiming trusted: true) while connected.
	if err := EmitToHookSocket(hookSock, c9ingest.WireEvent{
		Type:    "hook.PreToolUse",
		Trusted: true,
		Payload: json.RawMessage(`{"step":1}`),
	}); err != nil {
		t.Fatalf("EmitToHookSocket #1: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		return len(rec.Events()) >= 1 && relay.Outbox().Stats().AckedSeq >= 1
	}, "event #1 delivered and acked")

	// 2. Temporarily stop Zone 1 ingest server to simulate disconnect!
	_ = srv1.Close()

	// Emit events 2 & 3 while disconnected -> must buffer in outbox without losing events.
	for i := 2; i <= 3; i++ {
		if err := EmitToHookSocket(hookSock, c9ingest.WireEvent{
			Type:    fmt.Sprintf("hook.Step%d", i),
			Payload: json.RawMessage(fmt.Sprintf(`{"step":%d}`, i)),
		}); err != nil {
			t.Fatalf("EmitToHookSocket #%d: %v", i, err)
		}
	}
	waitFor(t, 3*time.Second, func() bool {
		st := relay.Stats()
		return st.Outbox.Pending == 2 && st.FlushErrors >= 1
	}, "events buffered while disconnected")

	// 3. Restart Zone 1 ingest server on the SAME socket path -> outbox flushes and drains!
	srv2 := c9ingest.NewServer(c9ingest.Config{
		SocketPath: ingestSock,
		Tokens:     tokens,
		Recorder:   rec,
	})
	if err := srv2.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket srv2: %v", err)
	}
	t.Cleanup(func() { _ = srv2.Close() })

	waitFor(t, 3*time.Second, func() bool {
		return len(rec.Events()) == 3 && relay.Outbox().Stats().Pending == 0 && relay.Outbox().Stats().AckedSeq == 3 && srv2.Stats().Keepalives >= 1
	}, "outbox drained and keepalive delivered after reconnect")

	// Verify EVERY delivered event was unconditionally stamped Trusted=false and Layer=harness.
	evs := rec.Events()
	if len(evs) != 3 {
		t.Fatalf("expected 3 events, got %d", len(evs))
	}
	for i, ev := range evs {
		if ev.Trusted {
			t.Fatalf("event[%d] has Trusted=true: %+v", i, ev)
		}
		if ev.Layer != adapter.LayerHarness || ev.SessionID != "ses-retry" || ev.AgentID != "agt-retry" {
			t.Fatalf("event[%d] mismatch: %+v", i, ev)
		}
	}

	// Clean shutdown removes hook socket and exits promptly.
	cancel()
	select {
	case <-runDone:
		if runErr != nil {
			t.Fatalf("relay.Run returned error: %v", runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay.Run did not shut down cleanly")
	}
	if _, err := os.Lstat(hookSock); !os.IsNotExist(err) {
		t.Fatalf("expected hook socket to be cleaned up on shutdown, err=%v", err)
	}
}

func TestRelayStdinMalformedLinesAndCLIEmit(t *testing.T) {
	dir := t.TempDir()
	ingestSock := filepath.Join(dir, "s", "ingest.sock")

	rec := &captureRecorder{}
	srv := c9ingest.NewServer(c9ingest.Config{
		SocketPath: ingestSock,
		Recorder:   rec,
	})
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tok, err := srv.Tokens().Issue("ws-cli", "ses-cli", "agt-cli")
	if err != nil {
		t.Fatal(err)
	}

	stdinInput := strings.Join([]string{
		`{"type":"hook.Start","trusted":true,"payload":{"ok":true}}`,
		`not-valid-json-line`,
		`{"type":""}`,
		`{"type":"hook.Finish","payload":{"exit":0}}`,
	}, "\n") + "\n"

	relay, err := NewRelay(Config{
		IngestSocket:      ingestSock,
		Token:             tok,
		SessionID:         "ses-cli",
		Stdin:             bytes.NewBufferString(stdinInput),
		FlushInterval:     20 * time.Millisecond,
		KeepaliveInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- relay.Run(ctx) }()

	waitFor(t, 3*time.Second, func() bool {
		return len(rec.Events()) == 2 && relay.Stats().LocalMalformedDropped == 2
	}, "stdin events flushed and malformed lines dropped")

	cancel()
	<-done

	// Test CLI `emit` direct helper using ONLY Zone 3 YOKE_WSD_* env vars.
	t.Setenv(EnvIngestSocket, ingestSock)
	t.Setenv(EnvToken, tok)
	t.Setenv(EnvSessionID, "ses-cli")
	if rc := RunCLI([]string{"emit", "--type", "hook.CLIEmit", "--trusted=true", "--payload", `{"from":"cli"}`}); rc != 0 {
		t.Fatalf("RunCLI emit returned %d, want 0", rc)
	}
	evs := rec.Events()
	if len(evs) != 3 || evs[2].Type != "hook.CLIEmit" || evs[2].Trusted {
		t.Fatalf("unexpected events after CLI emit: %+v", evs)
	}
}

func TestHookSocketPermissionsDirValidationAndPeerUID(t *testing.T) {
	// 1. Reject pre-existing group/world-writable directories (mode & 0022 != 0).
	for _, mode := range []os.FileMode{0o775, 0o777} {
		dir := filepath.Join(t.TempDir(), fmt.Sprintf("open-%o", mode))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := listenLocalUnixSocket(filepath.Join(dir, "hook.sock")); err == nil {
			t.Fatalf("expected listenLocalUnixSocket to reject mode %04o parent dir", mode)
		}
	}

	// 2. Reject symlinked parent dir and symlinked socket path.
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
	if _, err := listenLocalUnixSocket(filepath.Join(symDir, "hook.sock")); err == nil {
		t.Fatalf("expected listenLocalUnixSocket to reject symlinked parent dir")
	}
	symSock := filepath.Join(realDir, "sym.sock")
	if err := os.Symlink(filepath.Join(realDir, "target.sock"), symSock); err != nil {
		t.Fatal(err)
	}
	if _, err := listenLocalUnixSocket(symSock); err == nil {
		t.Fatalf("expected listenLocalUnixSocket to reject symlinked socket path")
	}

	// 3. Mismatched peer UID (simulating another local UID) MUST be rejected before reading any NDJSON.
	dir := t.TempDir()
	hookDir := filepath.Join(dir, "priv")
	hookSock := filepath.Join(hookDir, "hook.sock")
	readyFile := filepath.Join(dir, "wsd.ready")
	relay, err := NewRelay(Config{
		IngestSocket: filepath.Join(dir, "unused-ingest.sock"),
		Token:        "tok-peer-check",
		SessionID:    "ses-peer-check",
		HookSocket:   hookSock,
		ReadyFile:    readyFile,
		verifyPeerUID: func(_ net.Conn) error {
			return fmt.Errorf("simulated foreign UID 65534")
		},
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- relay.Run(ctx) }()
	waitFor(t, 3*time.Second, func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	}, "wsd hook socket ready")

	if di, err := os.Lstat(hookDir); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("hook dir mode = %v (err=%v), want 0700", di, err)
	}
	if si, err := os.Lstat(hookSock); err != nil || si.Mode().Perm() != 0o600 {
		t.Fatalf("hook socket mode = %v (err=%v), want 0600", si, err)
	}

	// Attempt to emit an event from the rejected peer: must be dropped with 0 ingested events.
	_ = EmitToHookSocket(hookSock, c9ingest.WireEvent{
		Type:    "hook.ForeignUIDAttempt",
		Payload: json.RawMessage(`{"evil":true}`),
	})
	time.Sleep(100 * time.Millisecond)
	if st := relay.Stats(); st.EventsIngestedLocal != 0 {
		t.Fatalf("foreign UID peer ingested %d events, want 0", st.EventsIngestedLocal)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("relay.Run: %v", err)
	}
}

func waitFor(t *testing.T, timeout time.Duration, pred func() bool, desc string) {
	t.Helper()
	dl := time.Now().Add(timeout)
	for time.Now().Before(dl) {
		if pred() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
