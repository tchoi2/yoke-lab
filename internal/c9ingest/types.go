package c9ingest

import (
	"context"
	"encoding/json"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
)

const (
	// TokenPrefix identifies per-workspace Zone 3 C9 ingest tokens so Zone 1
	// control-plane servers can unconditionally reject them on every route.
	TokenPrefix = "yoke_c9_"

	// DefaultMaxRequestBytes caps total HTTP request body size for C9 event batches.
	DefaultMaxRequestBytes = 64 * 1024 // 64 KiB

	// DefaultMaxKeepaliveBytes caps total HTTP request body size for C9 keepalives.
	DefaultMaxKeepaliveBytes = 4 * 1024 // 4 KiB

	// DefaultMaxBatchEvents caps the number of events accepted in a single C9 batch.
	DefaultMaxBatchEvents = 32

	// DefaultMaxEventBytes caps the serialized size of any individual C9 event item.
	DefaultMaxEventBytes = 16 * 1024 // 16 KiB

	// DefaultRateLimitPerSec is the sustained per-token event ingest rate.
	DefaultRateLimitPerSec = 20.0

	// DefaultRateLimitBurst is the per-token token-bucket burst size.
	DefaultRateLimitBurst = 40

	// DefaultKeepaliveInterval is the default C9 application keepalive period (60-120s spec).
	DefaultKeepaliveInterval = 60 * time.Second

	// DefaultTokenTTL is the default lifetime of a per-workspace Zone 3 C9 ingest token.
	DefaultTokenTTL = 24 * time.Hour
)

// WireEvent is the untrusted JSON event frame sent by a Zone 3 wsd relay over C9.
// Zone 1 unconditionally ignores Trusted and stamps Trusted=false, Layer=harness,
// and authoritative SessionID/AgentID from the validated ingest token binding.
type WireEvent struct {
	Seq       int64           `json:"seq"`
	Timestamp string          `json:"timestamp,omitempty"`
	Layer     string          `json:"layer,omitempty"`
	Type      string          `json:"type"`
	AgentID   string          `json:"agent_id,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	TaskID    string          `json:"task_id,omitempty"`
	TurnSeq   int             `json:"turn_seq,omitempty"`
	Harness   string          `json:"harness,omitempty"`
	NativeRef string          `json:"native_ref,omitempty"`
	Trusted   bool            `json:"trusted,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// IngestBatchRequest is the HTTP body for POST /v1/c9/sessions/{session_id}/events.
type IngestBatchRequest struct {
	RelaySessionID string            `json:"relay_session_id,omitempty"`
	Events         []json.RawMessage `json:"events"`
}

// IngestBatchResponse is the structured JSON ack/error response returned by Zone 1.
type IngestBatchResponse struct {
	OK               bool   `json:"ok"`
	Error            string `json:"error,omitempty"`
	Code             string `json:"code,omitempty"`
	SessionID        string `json:"session_id,omitempty"`
	RelaySessionID   string `json:"relay_session_id,omitempty"`
	AckSeq           int64  `json:"ack_seq"`
	Accepted         int    `json:"accepted,omitempty"`
	Deduplicated     int    `json:"deduplicated,omitempty"`
	MalformedDropped int    `json:"malformed_dropped,omitempty"`
	OversizedDropped int    `json:"oversized_dropped,omitempty"`
}

// KeepaliveRequest is the optional body for POST /v1/c9/sessions/{session_id}/keepalive
// or POST /v1/c9/keepalive.
type KeepaliveRequest struct {
	RelaySessionID string `json:"relay_session_id,omitempty"`
	AckSeq         int64  `json:"ack_seq,omitempty"`
	Pending        int    `json:"pending,omitempty"`
}

// KeepaliveResponse acknowledges a C9 keepalive frame without affecting agent liveness.
type KeepaliveResponse struct {
	OK             bool   `json:"ok"`
	SessionID      string `json:"session_id"`
	RelaySessionID string `json:"relay_session_id,omitempty"`
	AckSeq         int64  `json:"ack_seq"`
	ServerTime     string `json:"server_time"`
}

// HealthResponse reports basic liveness of the C9 ingest endpoint for an authenticated token.
type HealthResponse struct {
	OK        bool   `json:"ok"`
	SessionID string `json:"session_id"`
}

// Stats exposes atomic Zone 1 counters for C9 ingest visibility and DoS protection.
type Stats struct {
	Accepted             int64 `json:"accepted"`
	Deduplicated         int64 `json:"deduplicated"`
	Keepalives           int64 `json:"keepalives"`
	MalformedDropped     int64 `json:"malformed_dropped"`
	OversizedDropped     int64 `json:"oversized_dropped"`
	RateLimited          int64 `json:"rate_limited"`
	ForbiddenRejected    int64 `json:"forbidden_rejected"`
	UnauthorizedRejected int64 `json:"unauthorized_rejected"`
}

// EventRecorder persists or forwards a Zone 1-normalized untrusted C9 event for
// trajectory/hook visibility ONLY. Implementations MUST NOT mutate supervised agent
// liveness, policy, approvals, or spend/budget ledgers.
type EventRecorder interface {
	RecordC9Event(ctx context.Context, ev adapter.Event) error
}

// EventRecorderFunc adapts a plain function to EventRecorder.
type EventRecorderFunc func(ctx context.Context, ev adapter.Event) error

// RecordC9Event invokes f.
func (f EventRecorderFunc) RecordC9Event(ctx context.Context, ev adapter.Event) error {
	return f(ctx, ev)
}

// AdapterSinkRecorder forwards normalized untrusted C9 events to an adapter.EventSink
// via EmitEvent ONLY (never EmitUsage), enforcing Trusted=false and Layer=harness.
type AdapterSinkRecorder struct {
	Sink adapter.EventSink
}

// RecordC9Event stamps Trusted=false, Layer=LayerHarness, and TurnSeq=0 before
// forwarding to Sink.EmitEvent so untrusted Zone 3 events can never mutate turn state.
func (r AdapterSinkRecorder) RecordC9Event(_ context.Context, ev adapter.Event) error {
	if r.Sink == nil {
		return nil
	}
	ev.SchemaVersion = adapter.SchemaVersionC6
	ev.Layer = adapter.LayerHarness
	ev.Trusted = false
	ev.TurnSeq = 0
	r.Sink.EmitEvent(ev)
	return nil
}
