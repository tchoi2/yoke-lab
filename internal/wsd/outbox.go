package wsd

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/c9ingest"
)

const (
	DefaultMaxOutboxEntries = 512
	DefaultMaxOutboxBytes   = 512 * 1024 // 512 KiB
	DefaultMaxEntryBytes    = c9ingest.DefaultMaxEventBytes

	maxMetaTypeLen    = 128
	maxMetaHarnessLen = 64
	maxMetaRefLen     = 256
)

// OutboxConfig configures the bounded local at-least-once C9 outbox.
type OutboxConfig struct {
	// Path optionally enables bounded disk-backed persistence across wsd restarts.
	// When empty, the outbox operates strictly as a bounded in-memory ring.
	Path string

	// RelaySessionID optionally sets the relay session identifier. When empty, an
	// existing persisted ID is loaded or a fresh random ID is generated.
	RelaySessionID string

	// MaxEntries caps pending unacknowledged entries (default 512).
	MaxEntries int

	// MaxTotalBytes caps total serialized pending bytes (default 512 KiB).
	MaxTotalBytes int

	// MaxEntryBytes caps a single serialized event entry (default 16 KiB).
	MaxEntryBytes int
}

// OutboxStats reports current bounded outbox occupancy and sequence progress.
type OutboxStats struct {
	RelaySessionID  string `json:"relay_session_id"`
	NextSeq         int64  `json:"next_seq"`
	AckedSeq        int64  `json:"acked_seq"`
	Pending         int    `json:"pending"`
	PendingBytes    int    `json:"pending_bytes"`
	DroppedOverflow int64  `json:"dropped_overflow"`
}

type outboxEntry struct {
	event c9ingest.WireEvent
	raw   []byte
}

type outboxHeader struct {
	RelaySessionID string `json:"relay_session_id"`
	AckedSeq       int64  `json:"acked_seq"`
	NextSeq        int64  `json:"next_seq"`
}

// Outbox is a thread-safe, bounded at-least-once buffer for Zone 3 C9 events with
// monotonic sequence numbers and optional bounded disk persistence.
type Outbox struct {
	mu              sync.Mutex
	path            string
	maxEntries      int
	maxTotalBytes   int
	maxEntryBytes   int
	relaySessionID  string
	ackedSeq        int64
	nextSeq         int64
	entries         []outboxEntry
	totalBytes      int
	droppedOverflow int64
}

// NewOutbox initializes a bounded local outbox, loading persisted state if Path exists.
func NewOutbox(cfg OutboxConfig) (*Outbox, error) {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultMaxOutboxEntries
	}
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = DefaultMaxOutboxBytes
	}
	if cfg.MaxEntryBytes <= 0 {
		cfg.MaxEntryBytes = DefaultMaxEntryBytes
	}
	if cfg.MaxEntryBytes > cfg.MaxTotalBytes {
		cfg.MaxEntryBytes = cfg.MaxTotalBytes
	}

	relayID := strings.TrimSpace(cfg.RelaySessionID)
	if relayID == "" {
		relayID = newRelaySessionID()
	}

	o := &Outbox{
		path:           strings.TrimSpace(cfg.Path),
		maxEntries:     cfg.MaxEntries,
		maxTotalBytes:  cfg.MaxTotalBytes,
		maxEntryBytes:  cfg.MaxEntryBytes,
		relaySessionID: relayID,
		nextSeq:        1,
	}

	if o.path != "" {
		if err := o.loadFromDisk(); err != nil {
			return nil, err
		}
		if cfg.RelaySessionID != "" {
			o.relaySessionID = strings.TrimSpace(cfg.RelaySessionID)
		}
	}
	return o, nil
}

func newRelaySessionID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "relay-default"
	}
	return "relay-" + hex.EncodeToString(raw[:])
}

// RelaySessionID returns this outbox's monotonic relay session identifier.
func (o *Outbox) RelaySessionID() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.relaySessionID
}

// Append validates local fields, assigns the next monotonic sequence number (rotating
// relaySessionID before signed int64 overflow), bounds single-event size including
// metadata, evicts oldest entries if total bounds would be exceeded, and persists if disk-backed.
func (o *Outbox) Append(ev c9ingest.WireEvent) (int64, error) {
	if err := validateLocalEvent(&ev); err != nil {
		return 0, err
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if o.nextSeq <= 0 || o.nextSeq >= math.MaxInt64 {
		o.rotateRelayLocked()
	}

	ev.Seq = o.nextSeq
	raw, boundedEv, err := o.marshalBoundedEvent(ev)
	if err != nil {
		return 0, err
	}
	if len(raw) > o.maxEntryBytes || len(raw) > o.maxTotalBytes {
		return 0, fmt.Errorf("wsd outbox: bounded event (%d bytes) exceeds capacity (entry=%d total=%d)", len(raw), o.maxEntryBytes, o.maxTotalBytes)
	}
	if o.nextSeq < math.MaxInt64 {
		o.nextSeq++
	} else {
		o.rotateRelayLocked()
		boundedEv.Seq = o.nextSeq
		raw, boundedEv, err = o.marshalBoundedEvent(boundedEv)
		if err != nil {
			return 0, err
		}
		o.nextSeq++
	}

	for len(o.entries) > 0 && (len(o.entries) >= o.maxEntries || o.totalBytes+len(raw) > o.maxTotalBytes) {
		o.totalBytes -= len(o.entries[0].raw)
		o.entries = o.entries[1:]
		o.droppedOverflow++
	}

	o.entries = append(o.entries, outboxEntry{
		event: boundedEv,
		raw:   raw,
	})
	o.totalBytes += len(raw)

	if o.path != "" {
		_ = o.persistLocked()
	}
	return boundedEv.Seq, nil
}

// PeekBatch returns up to maxEvents oldest unacknowledged events whose combined
// serialized byte size stays within maxBytes.
func (o *Outbox) PeekBatch(maxEvents, maxBytes int) []c9ingest.WireEvent {
	if maxEvents <= 0 {
		maxEvents = c9ingest.DefaultMaxBatchEvents
	}
	if maxBytes <= 0 {
		maxBytes = c9ingest.DefaultMaxRequestBytes - 2048
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if len(o.entries) == 0 {
		return nil
	}

	out := make([]c9ingest.WireEvent, 0, min(maxEvents, len(o.entries)))
	used := 128 // envelope overhead
	for _, e := range o.entries {
		if len(out) >= maxEvents {
			break
		}
		itemSize := len(e.raw) + 2
		if len(out) > 0 && used+itemSize > maxBytes {
			break
		}
		out = append(out, e.event)
		used += itemSize
	}
	return out
}

// Ack advances ackedSeq and prunes all buffered events with seq <= ackSeq.
// If ackSeq reaches math.MaxInt64, the outbox safely rotates relaySessionID and
// resets nextSeq=1 instead of overflowing signed int64 to math.MinInt64.
func (o *Outbox) Ack(ackSeq int64) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	if ackSeq <= o.ackedSeq {
		return nil
	}

	kept := o.entries[:0]
	o.totalBytes = 0
	for _, e := range o.entries {
		if e.event.Seq <= ackSeq {
			continue
		}
		kept = append(kept, e)
		o.totalBytes += len(e.raw)
	}
	for i := len(kept); i < len(o.entries); i++ {
		o.entries[i] = outboxEntry{}
	}
	o.entries = kept

	if ackSeq >= math.MaxInt64 {
		o.rotateRelayLocked()
	} else {
		o.ackedSeq = ackSeq
		if o.nextSeq <= ackSeq {
			o.nextSeq = ackSeq + 1
		}
	}

	if o.path != "" {
		return o.persistLocked()
	}
	return nil
}

func (o *Outbox) rotateRelayLocked() {
	o.relaySessionID = newRelaySessionID()
	o.ackedSeq = 0
	o.nextSeq = 1
	o.totalBytes = 0
	kept := o.entries[:0]
	for _, e := range o.entries {
		e.event.Seq = o.nextSeq
		raw, bounded, err := o.marshalBoundedEvent(e.event)
		if err != nil || len(raw) > o.maxEntryBytes || len(raw) > o.maxTotalBytes {
			continue
		}
		o.nextSeq++
		kept = append(kept, outboxEntry{event: bounded, raw: raw})
		o.totalBytes += len(raw)
	}
	o.entries = kept
}

// DropFront removes the single oldest pending event (used to prevent head-of-line
// blocking if a single entry is permanently rejected as malformed/oversized).
func (o *Outbox) DropFront() bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	if len(o.entries) == 0 {
		return false
	}
	o.totalBytes -= len(o.entries[0].raw)
	o.entries = o.entries[1:]
	if o.path != "" {
		_ = o.persistLocked()
	}
	return true
}

// Stats returns a snapshot of outbox occupancy and sequence state.
func (o *Outbox) Stats() OutboxStats {
	o.mu.Lock()
	defer o.mu.Unlock()
	return OutboxStats{
		RelaySessionID:  o.relaySessionID,
		NextSeq:         o.nextSeq,
		AckedSeq:        o.ackedSeq,
		Pending:         len(o.entries),
		PendingBytes:    o.totalBytes,
		DroppedOverflow: o.droppedOverflow,
	}
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func truncateString(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func validateLocalEvent(ev *c9ingest.WireEvent) error {
	ev.Type = strings.TrimSpace(ev.Type)
	if ev.Type == "" || hasASCIIControl(ev.Type) || strings.ContainsAny(ev.Type, " \t") {
		return fmt.Errorf("wsd outbox: invalid event type %q", ev.Type)
	}
	if len(ev.Type) > maxMetaTypeLen {
		ev.Type = ev.Type[:maxMetaTypeLen]
	}
	if ev.TurnSeq < 0 {
		ev.TurnSeq = 0
	}
	if rawTS := strings.TrimSpace(ev.Timestamp); rawTS != "" {
		if _, err := time.Parse(time.RFC3339Nano, rawTS); err != nil {
			return fmt.Errorf("wsd outbox: invalid RFC3339 timestamp %q: %w", rawTS, err)
		}
		ev.Timestamp = rawTS
	}
	ev.Harness = truncateString(strings.TrimSpace(ev.Harness), maxMetaHarnessLen)
	if hasASCIIControl(ev.Harness) {
		return fmt.Errorf("wsd outbox: invalid control characters in harness")
	}
	ev.TaskID = truncateString(strings.TrimSpace(ev.TaskID), maxMetaRefLen)
	if hasASCIIControl(ev.TaskID) {
		return fmt.Errorf("wsd outbox: invalid control characters in task_id")
	}
	ev.NativeRef = truncateString(strings.TrimSpace(ev.NativeRef), maxMetaRefLen)
	if hasASCIIControl(ev.NativeRef) {
		return fmt.Errorf("wsd outbox: invalid control characters in native_ref")
	}
	if rawPayload := bytes.TrimSpace(ev.Payload); len(rawPayload) > 0 && !bytes.Equal(rawPayload, []byte("null")) {
		if rawPayload[0] != '{' || !json.Valid(rawPayload) {
			return fmt.Errorf("wsd outbox: event payload must be a valid JSON object")
		}
	}
	return nil
}

func (o *Outbox) marshalBoundedEvent(ev c9ingest.WireEvent) ([]byte, c9ingest.WireEvent, error) {
	ev.Type = truncateString(strings.TrimSpace(ev.Type), maxMetaTypeLen)
	ev.Harness = truncateString(strings.TrimSpace(ev.Harness), maxMetaHarnessLen)
	ev.TaskID = truncateString(strings.TrimSpace(ev.TaskID), maxMetaRefLen)
	ev.NativeRef = truncateString(strings.TrimSpace(ev.NativeRef), maxMetaRefLen)

	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, c9ingest.WireEvent{}, err
	}
	if len(raw) <= o.maxEntryBytes {
		return raw, ev, nil
	}

	// Preserve 25% head + 75% tail preview of oversized payloads so untrusted output
	// stays strictly within single-event C9 caps without dropping the event metadata.
	origPayload := string(bytes.TrimSpace(ev.Payload))
	origLen := len(origPayload)
	budget := o.maxEntryBytes - 512
	if budget < 128 {
		budget = 128
	}
	if origLen > 0 {
		preview := boundPreview(origPayload, budget)
		summary, _ := json.Marshal(map[string]any{
			"truncated":      true,
			"original_bytes": origLen,
			"preview":        preview,
		})
		ev.Payload = summary
	}

	raw, err = json.Marshal(ev)
	if err != nil {
		return nil, c9ingest.WireEvent{}, err
	}
	if len(raw) > o.maxEntryBytes {
		ev.Payload = json.RawMessage(`{"truncated":true}`)
		raw, err = json.Marshal(ev)
		if err != nil {
			return nil, c9ingest.WireEvent{}, err
		}
	}
	if len(raw) > o.maxEntryBytes {
		// Trim optional metadata fields if the entry still exceeds a tight maxEntryBytes cap.
		ev.NativeRef = truncateString(ev.NativeRef, 64)
		ev.TaskID = truncateString(ev.TaskID, 64)
		ev.Harness = truncateString(ev.Harness, 32)
		ev.Payload = nil
		raw, err = json.Marshal(ev)
		if err != nil {
			return nil, c9ingest.WireEvent{}, err
		}
	}
	if len(raw) > o.maxEntryBytes {
		return nil, c9ingest.WireEvent{}, fmt.Errorf("wsd outbox: event (%d bytes) exceeds max_entry_bytes (%d)", len(raw), o.maxEntryBytes)
	}
	return raw, ev, nil
}

func boundPreview(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const marker = "...[truncated]..."
	if maxBytes <= len(marker)+4 {
		return s[:maxBytes]
	}
	avail := maxBytes - len(marker)
	head := avail / 4
	tail := avail - head
	return s[:head] + marker + s[len(s)-tail:]
}

func (o *Outbox) loadFromDisk() error {
	fi, err := os.Lstat(o.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("wsd outbox stat %s: %w", o.path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("wsd outbox path %q must be a regular file", o.path)
	}

	f, err := os.Open(o.path)
	if err != nil {
		return fmt.Errorf("wsd outbox open %s: %w", o.path, err)
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), o.maxEntryBytes*2+4096)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if lineNo == 1 {
			var hdr outboxHeader
			if json.Unmarshal(line, &hdr) == nil && hdr.RelaySessionID != "" {
				if hdr.AckedSeq >= math.MaxInt64 || hdr.NextSeq <= 0 || hdr.NextSeq >= math.MaxInt64 {
					o.relaySessionID = newRelaySessionID()
					o.ackedSeq = 0
					o.nextSeq = 1
					continue
				}
				o.relaySessionID = hdr.RelaySessionID
				if hdr.AckedSeq > o.ackedSeq {
					o.ackedSeq = hdr.AckedSeq
				}
				if hdr.NextSeq > o.nextSeq {
					o.nextSeq = hdr.NextSeq
				}
				continue
			}
		}
		var ev c9ingest.WireEvent
		if json.Unmarshal(line, &ev) != nil || ev.Seq <= 0 || ev.Seq >= math.MaxInt64 || validateLocalEvent(&ev) != nil {
			continue
		}
		if ev.Seq <= o.ackedSeq {
			continue
		}
		if ev.Seq >= o.nextSeq && ev.Seq < math.MaxInt64 {
			o.nextSeq = ev.Seq + 1
		}
		raw, boundedEv, merr := o.marshalBoundedEvent(ev)
		if merr != nil || len(raw) > o.maxEntryBytes || len(raw) > o.maxTotalBytes {
			continue
		}
		for len(o.entries) > 0 && (len(o.entries) >= o.maxEntries || o.totalBytes+len(raw) > o.maxTotalBytes) {
			o.totalBytes -= len(o.entries[0].raw)
			o.entries = o.entries[1:]
			o.droppedOverflow++
		}
		o.entries = append(o.entries, outboxEntry{event: boundedEv, raw: raw})
		o.totalBytes += len(raw)
	}
	return nil
}

func (o *Outbox) persistLocked() error {
	dir := filepath.Dir(o.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	var buf bytes.Buffer
	hdrBytes, err := json.Marshal(outboxHeader{
		RelaySessionID: o.relaySessionID,
		AckedSeq:       o.ackedSeq,
		NextSeq:        o.nextSeq,
	})
	if err != nil {
		return err
	}
	buf.Write(hdrBytes)
	buf.WriteByte('\n')
	for _, e := range o.entries {
		buf.Write(e.raw)
		buf.WriteByte('\n')
	}

	tmpPath := o.path + ".tmp"
	if fi, err := os.Lstat(tmpPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("wsd outbox refusing symlink temp path %q", tmpPath)
	}
	if err := os.WriteFile(tmpPath, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, o.path)
}
