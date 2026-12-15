package wsd

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/c9ingest"
)

// Regression test (F6): Defense-in-depth against signed int64 overflow on seq / ack_seq!
//  1. Zone 1 c9ingest MUST reject seq == math.MaxInt64 with HTTP 400 Bad Request so a
//     compromised peer cannot poison a relay_session_id high-water mark.
//  2. Outbox.Ack(math.MaxInt64) AND disk reload with ack_seq == math.MaxInt64 MUST safely
//     rotate relaySessionID and reset nextSeq = 1 instead of wrapping negative (math.MinInt64).
func TestRedTeam_WSD_MaxInt64AckSeqOverflowsOutboxNextSeq(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "s", "ingest.sock")
	rec := &captureRecorder{}
	srv := c9ingest.NewServer(c9ingest.Config{
		SocketPath: sock,
		Recorder:   rec,
	})
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tok, err := srv.Tokens().Issue("ws-ovf", "ses-ovf", "agt-ovf")
	if err != nil {
		t.Fatal(err)
	}

	relay, err := NewRelay(Config{
		IngestSocket:   sock,
		Token:          tok,
		SessionID:      "ses-ovf",
		RelaySessionID: "relay-victim",
	})
	if err != nil {
		t.Fatal(err)
	}

	cli := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
		Timeout: 3 * time.Second,
	}
	poisonBody := fmt.Sprintf(`{"relay_session_id":"relay-victim","events":[{"seq":%d,"type":"hook.Poison"}]}`, int64(math.MaxInt64))
	req, _ := http.NewRequest(http.MethodPost, "http://c9.local/v1/c9/sessions/ses-ovf/events", strings.NewReader(poisonBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Zone 1 accepted seq=math.MaxInt64 with HTTP %d (want 400 Bad Request)", resp.StatusCode)
	}

	// Legitimate wsd enqueues event 1 and flushes cleanly.
	if _, err := relay.Enqueue(c9ingest.WireEvent{Type: "hook.Legit1"}); err != nil {
		t.Fatal(err)
	}
	if err := relay.FlushOnce(context.Background()); err != nil {
		t.Fatalf("FlushOnce: %v", err)
	}
	seq2, err := relay.Enqueue(c9ingest.WireEvent{Type: "hook.Legit2"})
	if err != nil {
		t.Fatal(err)
	}
	if seq2 <= 0 {
		t.Fatalf("nextSeq overflowed to %d", seq2)
	}

	// Direct Outbox.Ack(math.MaxInt64) MUST rotate relaySessionID and keep nextSeq == 1 (positive).
	ob, err := NewOutbox(OutboxConfig{
		Path:           filepath.Join(dir, "outbox.jsonl"),
		RelaySessionID: "relay-direct",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ob.Append(c9ingest.WireEvent{Type: "hook.BeforeMax"}); err != nil {
		t.Fatal(err)
	}
	ob.Ack(math.MaxInt64)
	if ob.RelaySessionID() == "relay-direct" {
		t.Fatal("expected Outbox.Ack(math.MaxInt64) to rotate relaySessionID")
	}
	rotatedSeq, err := ob.Append(c9ingest.WireEvent{Type: "hook.AfterMax"})
	if err != nil {
		t.Fatal(err)
	}
	if rotatedSeq != 1 {
		t.Fatalf("expected rotated seq=1 after Ack(math.MaxInt64), got %d", rotatedSeq)
	}

	// Reloading an on-disk outbox poisoned with acked_seq=math.MaxInt64 MUST also rotate safely.
	poisonFile := filepath.Join(dir, "poison.jsonl")
	metaLine := fmt.Sprintf(`{"relay_session_id":"relay-disk","acked_seq":%d,"next_seq":%d}`+"\n", int64(math.MaxInt64), int64(math.MaxInt64))
	if err := os.WriteFile(poisonFile, []byte(metaLine), 0o600); err != nil {
		t.Fatal(err)
	}
	ob2, err := NewOutbox(OutboxConfig{Path: poisonFile})
	if err != nil {
		t.Fatal(err)
	}
	diskSeq, err := ob2.Append(c9ingest.WireEvent{Type: "hook.AfterDiskMax"})
	if err != nil {
		t.Fatal(err)
	}
	if diskSeq != 1 || ob2.RelaySessionID() == "relay-disk" {
		t.Fatalf("disk reload failed to rotate math.MaxInt64: seq=%d relay=%q", diskSeq, ob2.RelaySessionID())
	}
}

// Regression test (F12): Multi-event malformed batches MUST NEVER head-of-line deadlock FlushOnce:
//  1. Outbox.Append rejects invalid local event types/timestamps upfront;
//  2. Even when >=2 locally-accepted events are rejected by Zone 1 with HTTP 400/413 in a batch
//     (e.g. server MaxEventBytes smaller than outbox MaxEntryBytes), FlushOnce probes/drops the
//     permanently rejected head events individually and delivers subsequent valid events cleanly.
func TestRedTeam_WSD_FlushOnceHeadOfLineDeadlockOnMultiMalformedBatch(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "s", "ingest.sock")
	rec := &captureRecorder{}
	srv := c9ingest.NewServer(c9ingest.Config{
		SocketPath:    sock,
		Recorder:      rec,
		MaxEventBytes: 512,
	})
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tok, err := srv.Tokens().Issue("ws-hol", "ses-hol", "agt-hol")
	if err != nil {
		t.Fatal(err)
	}

	relay, err := NewRelay(Config{
		IngestSocket:   sock,
		Token:          tok,
		SessionID:      "ses-hol",
		MaxBatchEvents: 2,
		MaxEntryBytes:  2048,
		MaxOutboxBytes: 16384,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Local validation rejects whitespace types and invalid timestamps upfront.
	if _, err := relay.Enqueue(c9ingest.WireEvent{Type: "bad type 1"}); err == nil {
		t.Fatal("expected local validation to reject whitespace in Type")
	}
	if _, err := relay.Enqueue(c9ingest.WireEvent{Type: "bad type 2"}); err == nil {
		t.Fatal("expected local validation to reject whitespace in Type")
	}
	if _, err := relay.Enqueue(c9ingest.WireEvent{Type: "hook.BadTS", Timestamp: "not-a-timestamp"}); err == nil {
		t.Fatal("expected local validation to reject invalid RFC3339 Timestamp")
	}

	// Enqueue 2 events that pass local Outbox bounds (<=2048 B) but are rejected by Zone 1
	// (MaxEventBytes=512 -> HTTP 400/413), followed by a valid small event!
	bigPayload := json.RawMessage(fmt.Sprintf(`{"blob":%q}`, strings.Repeat("A", 900)))
	if _, err := relay.Enqueue(c9ingest.WireEvent{Type: "hook.TooBig1", Payload: bigPayload}); err != nil {
		t.Fatalf("Enqueue big1: %v", err)
	}
	if _, err := relay.Enqueue(c9ingest.WireEvent{Type: "hook.TooBig2", Payload: bigPayload}); err != nil {
		t.Fatalf("Enqueue big2: %v", err)
	}
	if _, err := relay.Enqueue(c9ingest.WireEvent{Type: "hook.ValidAfterBad", Payload: json.RawMessage(`{"ok":true}`)}); err != nil {
		t.Fatalf("Enqueue valid: %v", err)
	}

	for i := 0; i < 10; i++ {
		_ = relay.FlushOnce(context.Background())
		if len(rec.Events()) > 0 {
			break
		}
	}

	got := rec.Events()
	if len(got) != 1 || got[0].Type != "hook.ValidAfterBad" {
		t.Fatalf("head-of-line deadlock: expected hook.ValidAfterBad delivered, got=%+v pending=%d flushErrors=%d",
			got, relay.Outbox().Stats().Pending, relay.Stats().FlushErrors)
	}
}

// Regression test (F13): Outbox MUST bound metadata fields (Type, Harness, TaskID, NativeRef)
// AND fail closed if a single marshaled event still exceeds MaxEntryBytes or MaxTotalBytes.
func TestRedTeam_WSD_OutboxOversizedMetadataBypassesByteBounds(t *testing.T) {
	ob, err := NewOutbox(OutboxConfig{
		MaxEntries:    4,
		MaxTotalBytes: 2048,
		MaxEntryBytes: 512,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = ob.Append(c9ingest.WireEvent{
		Type:      "hook.Meta",
		NativeRef: strings.Repeat("X", 8192),
		TaskID:    strings.Repeat("T", 4096),
		Harness:   strings.Repeat("H", 2048),
		Payload:   json.RawMessage(`{"ok":true}`),
	})
	if err != nil {
		// Rejecting oversized metadata is also safe.
		return
	}
	st := ob.Stats()
	if st.PendingBytes > 512 {
		t.Fatalf("outbox bound bypass: single event stored %d bytes (exceeds MaxEntryBytes=512)", st.PendingBytes)
	}

	// Verify fail-closed behavior when MaxEntryBytes is too tiny even for truncated metadata.
	tiny, err := NewOutbox(OutboxConfig{
		MaxEntries:    4,
		MaxTotalBytes: 128,
		MaxEntryBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tiny.Append(c9ingest.WireEvent{
		Type:      "hook.Meta",
		NativeRef: strings.Repeat("X", 256),
		Payload:   json.RawMessage(`{"ok":true}`),
	}); err == nil {
		t.Fatalf("expected fail-closed error when marshaled event exceeds MaxEntryBytes=64, got pendingBytes=%d", tiny.Stats().PendingBytes)
	}
}
