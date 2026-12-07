package opencode

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// maxSSELineBytes bounds each SSE line read to 16 MiB so oversized frames cannot exhaust memory.
	maxSSELineBytes   = 16 * 1024 * 1024
	defaultRPCTimeout = 30 * time.Second
)

var (
	// ErrSSELineTooLong is returned when an SSE line exceeds maxSSELineBytes.
	ErrSSELineTooLong = errors.New("sse line exceeds maximum 16 MiB bound")
	// ErrSessionNotFound is returned when GET /session/{id} returns 404.
	ErrSessionNotFound = errors.New("opencode session not found")
)

// SSEEvent represents a single decoded Server-Sent Event frame.
type SSEEvent struct {
	Event string
	ID    string
	Data  []byte
}

// SSEReader reads Server-Sent Events using a 16 MiB bounded line reader.
type SSEReader struct {
	br       *bufio.Reader
	maxBytes int
}

// NewSSEReader creates an SSEReader with the default 16 MiB line bound.
func NewSSEReader(r io.Reader) *SSEReader {
	return NewSSEReaderBounded(r, maxSSELineBytes)
}

// NewSSEReaderBounded creates an SSEReader with a custom maximum line byte limit.
func NewSSEReaderBounded(r io.Reader, maxBytes int) *SSEReader {
	if maxBytes <= 0 {
		maxBytes = maxSSELineBytes
	}
	return &SSEReader{
		br:       bufio.NewReaderSize(r, 64*1024),
		maxBytes: maxBytes,
	}
}

func (sr *SSEReader) readLineBounded() (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := sr.br.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return string(buf), nil
			}
			return "", err
		}
		if len(buf)+len(frag) > sr.maxBytes {
			// Drain remainder of the oversized line to keep stream framing clear if inspected.
			for isPrefix {
				_, isPrefix, err = sr.br.ReadLine()
				if err != nil {
					break
				}
			}
			return "", ErrSSELineTooLong
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return string(buf), nil
		}
	}
}

// Next reads the next complete SSE event, skipping keepalive comments and empty frames.
func (sr *SSEReader) Next() (SSEEvent, error) {
	var ev SSEEvent
	var dataLines [][]byte
	hasData := false

	for {
		line, err := sr.readLineBounded()
		if err != nil {
			if errors.Is(err, io.EOF) && hasData {
				ev.Data = bytes.Join(dataLines, []byte("\n"))
				return ev, nil
			}
			return SSEEvent{}, err
		}

		// Blank line dispatches accumulated event.
		if line == "" {
			if hasData {
				ev.Data = bytes.Join(dataLines, []byte("\n"))
				return ev, nil
			}
			ev = SSEEvent{}
			continue
		}

		// Comment line (e.g. ": keepalive").
		if strings.HasPrefix(line, ":") {
			continue
		}

		field, val, hasColon := strings.Cut(line, ":")
		if !hasColon {
			field = line
			val = ""
		} else if strings.HasPrefix(val, " ") {
			val = val[1:]
		}

		switch field {
		case "event":
			ev.Event = val
		case "id":
			ev.ID = val
		case "data":
			dataLines = append(dataLines, []byte(val))
			hasData = true
		case "retry":
			// Ignored by reader; client manages reconnect policy.
		}
	}
}

// WireEvent is the decoded opencode v2 SSE JSON envelope.
type WireEvent struct {
	Type       string          `json:"type"`
	Properties json.RawMessage `json:"properties"`
	Raw        json.RawMessage `json:"-"`
}

// DecodeWireEvent unmarshals an SSE data payload into a WireEvent, also unwrapping
// global event envelopes of the form {"directory": "...", "payload": {"type": ..., "properties": ...}}.
func DecodeWireEvent(data []byte) (WireEvent, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return WireEvent{}, fmt.Errorf("empty sse event payload")
	}
	var env struct {
		Type       string          `json:"type"`
		Properties json.RawMessage `json:"properties"`
		Payload    *struct {
			Type       string          `json:"type"`
			Properties json.RawMessage `json:"properties"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return WireEvent{}, err
	}
	rawCopy := append(json.RawMessage(nil), trimmed...)
	if env.Type != "" {
		return WireEvent{
			Type:       env.Type,
			Properties: env.Properties,
			Raw:        rawCopy,
		}, nil
	}
	if env.Payload != nil && env.Payload.Type != "" {
		return WireEvent{
			Type:       env.Payload.Type,
			Properties: env.Payload.Properties,
			Raw:        rawCopy,
		}, nil
	}
	return WireEvent{}, fmt.Errorf("sse event missing type field")
}

// EventStream wraps an active GET /event HTTP response stream.
type EventStream struct {
	body   io.ReadCloser
	reader *SSEReader
}

// NextEvent reads and decodes the next SSE event from the stream.
func (es *EventStream) NextEvent() (SSEEvent, error) {
	return es.reader.Next()
}

// Close closes the underlying HTTP response body.
func (es *EventStream) Close() error {
	if es == nil || es.body == nil {
		return nil
	}
	return es.body.Close()
}

// SessionInfo describes an opencode session returned by POST/GET /session.
type SessionInfo struct {
	ID        string `json:"id"`
	Title     string `json:"title,omitempty"`
	ParentID  string `json:"parentID,omitempty"`
	Directory string `json:"directory,omitempty"`
}

// CreateSessionReq is the payload for POST /session.
type CreateSessionReq struct {
	ID        string `json:"id,omitempty"`
	Title     string `json:"title,omitempty"`
	ParentID  string `json:"parentID,omitempty"`
	Directory string `json:"directory,omitempty"`
}

// MessagePart is a content part inside POST /session/{id}/message.
type MessagePart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ModelRef specifies an optional model override on POST /session/{id}/message.
type ModelRef struct {
	ProviderID string `json:"providerID,omitempty"`
	ModelID    string `json:"modelID,omitempty"`
}

// PostMessageReq is the payload for POST /session/{id}/message.
type PostMessageReq struct {
	Parts []MessagePart `json:"parts"`
	Model *ModelRef     `json:"model,omitempty"`
	Steer bool          `json:"steer,omitempty"`
}

// PermissionReplyReq is the payload for POST /session/{id}/permissions/{permissionID}.
type PermissionReplyReq struct {
	Response string `json:"response"` // "once" | "always" | "reject"
	Reason   string `json:"reason,omitempty"`
}

// ForkSessionReq is the payload for POST /session/{id}/fork.
type ForkSessionReq struct {
	ID     string `json:"id,omitempty"`
	Prompt string `json:"prompt,omitempty"`
}

// Client is a pure-stdlib HTTP/SSE client for the opencode v2 server API.
type Client struct {
	rpcClient *http.Client
	sseClient *http.Client
}

// NewClient constructs a Client. If base is non-nil, its Transport is reused;
// the SSE client always runs with Timeout = 0 so long-lived streams are not truncated.
func NewClient(base *http.Client) *Client {
	rpc := &http.Client{Timeout: defaultRPCTimeout}
	sse := &http.Client{Timeout: 0}
	if base != nil {
		if base.Timeout > 0 {
			rpc.Timeout = base.Timeout
		}
		if base.Transport != nil {
			rpc.Transport = base.Transport
			sse.Transport = base.Transport
		}
	}
	return &Client{
		rpcClient: rpc,
		sseClient: sse,
	}
}

func trimBaseURL(baseURL string) string {
	return strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

func appendDirectoryQuery(rawURL, dir string) string {
	if dir == "" {
		return rawURL
	}
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + "directory=" + url.QueryEscape(dir)
}

func readErrorBody(r io.Reader) string {
	if r == nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(r, 4096))
	return strings.TrimSpace(string(b))
}

// Health checks GET /global/health and falls back to GET /health on 404.
func (c *Client) Health(ctx context.Context, baseURL string) error {
	base := trimBaseURL(baseURL)
	paths := []string{"/global/health", "/health"}
	var lastErr error
	for i, p := range paths {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+p, nil)
		if err != nil {
			return err
		}
		resp, err := c.rpcClient.Do(req)
		if err != nil {
			lastErr = err
			return err
		}
		body := readErrorBody(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("health %s: status %d (%s)", p, resp.StatusCode, body)
		if resp.StatusCode == http.StatusNotFound && i == 0 {
			continue
		}
		return lastErr
	}
	return lastErr
}

// CreateSession calls POST /session.
func (c *Client) CreateSession(ctx context.Context, baseURL string, in CreateSessionReq) (SessionInfo, error) {
	u := appendDirectoryQuery(trimBaseURL(baseURL)+"/session", in.Directory)
	payload, err := json.Marshal(in)
	if err != nil {
		return SessionInfo{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return SessionInfo{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return SessionInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionInfo{}, fmt.Errorf("create session: status %d (%s)", resp.StatusCode, readErrorBody(resp.Body))
	}
	var out SessionInfo
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return SessionInfo{}, fmt.Errorf("decode create session response: %w", err)
	}
	if out.ID == "" {
		return SessionInfo{}, fmt.Errorf("create session: empty session id returned")
	}
	return out, nil
}

// GetSession calls GET /session/{id}.
func (c *Client) GetSession(ctx context.Context, baseURL, sessionID, workDir string) (SessionInfo, error) {
	u := appendDirectoryQuery(trimBaseURL(baseURL)+"/session/"+url.PathEscape(sessionID), workDir)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return SessionInfo{}, err
	}
	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return SessionInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return SessionInfo{}, ErrSessionNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionInfo{}, fmt.Errorf("get session %q: status %d (%s)", sessionID, resp.StatusCode, readErrorBody(resp.Body))
	}
	var out SessionInfo
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return SessionInfo{}, fmt.Errorf("decode get session response: %w", err)
	}
	if out.ID == "" {
		out.ID = sessionID
	}
	return out, nil
}

// SubscribeEvents opens GET /event and returns once HTTP 200 headers are received,
// ensuring the server has registered the SSE subscriber before subsequent POST calls.
func (c *Client) SubscribeEvents(ctx context.Context, baseURL, workDir string) (*EventStream, error) {
	u := appendDirectoryQuery(trimBaseURL(baseURL)+"/event", workDir)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := c.sseClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := readErrorBody(resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("subscribe events: status %d (%s)", resp.StatusCode, body)
	}
	return &EventStream{
		body:   resp.Body,
		reader: NewSSEReader(resp.Body),
	}, nil
}

// PostMessage submits a coalesced inbox batch or mid-turn steer via POST /session/{id}/message.
// Uses the non-timeout client transport so blocking opencode servers do not time out on long turns;
// callers bound execution via ctx.
func (c *Client) PostMessage(ctx context.Context, baseURL, sessionID, workDir string, in PostMessageReq) error {
	u := appendDirectoryQuery(trimBaseURL(baseURL)+"/session/"+url.PathEscape(sessionID)+"/message", workDir)
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.sseClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("post message: status %d (%s)", resp.StatusCode, readErrorBody(resp.Body))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return nil
}

// AbortSession calls POST /session/{id}/abort to cooperatively interrupt the active turn.
func (c *Client) AbortSession(ctx context.Context, baseURL, sessionID, workDir string) error {
	u := appendDirectoryQuery(trimBaseURL(baseURL)+"/session/"+url.PathEscape(sessionID)+"/abort", workDir)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("abort session %q: status %d (%s)", sessionID, resp.StatusCode, readErrorBody(resp.Body))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	return nil
}

// RespondPermission posts a permission decision to POST /session/{id}/permissions/{permissionID}.
func (c *Client) RespondPermission(ctx context.Context, baseURL, sessionID, permissionID, workDir string, in PermissionReplyReq) error {
	u := appendDirectoryQuery(
		trimBaseURL(baseURL)+"/session/"+url.PathEscape(sessionID)+"/permissions/"+url.PathEscape(permissionID),
		workDir,
	)
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("respond permission %q: status %d (%s)", permissionID, resp.StatusCode, readErrorBody(resp.Body))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	return nil
}

// ForkSession calls POST /session/{id}/fork without mutating the source session.
func (c *Client) ForkSession(ctx context.Context, baseURL, sourceID, workDir string, in ForkSessionReq) (SessionInfo, error) {
	u := appendDirectoryQuery(trimBaseURL(baseURL)+"/session/"+url.PathEscape(sourceID)+"/fork", workDir)
	payload, err := json.Marshal(in)
	if err != nil {
		return SessionInfo{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return SessionInfo{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return SessionInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionInfo{}, fmt.Errorf("fork session %q: status %d (%s)", sourceID, resp.StatusCode, readErrorBody(resp.Body))
	}
	var out SessionInfo
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return SessionInfo{}, fmt.Errorf("decode fork session response: %w", err)
	}
	if out.ID == "" {
		return SessionInfo{}, fmt.Errorf("fork session: empty session id returned")
	}
	return out, nil
}
