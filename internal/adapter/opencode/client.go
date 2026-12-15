package opencode

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

const (
	// maxSSELineBytes bounds each SSE line read to 16 MiB so oversized frames cannot exhaust memory.
	maxSSELineBytes   = 16 * 1024 * 1024
	defaultRPCTimeout = 30 * time.Second
	serverAuthUser    = "opencode"
)

var (
	// ErrSSELineTooLong is returned when an SSE line exceeds maxSSELineBytes.
	ErrSSELineTooLong = errors.New("sse line exceeds maximum 16 MiB bound")
	// ErrSessionNotFound is returned when GET /api/session/{id} returns 404.
	ErrSessionNotFound = errors.New("opencode session not found")
	// ErrUnauthorized is returned when the opencode server rejects authentication (HTTP 401).
	ErrUnauthorized = errors.New("opencode server unauthorized")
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

		if line == "" {
			if hasData {
				ev.Data = bytes.Join(dataLines, []byte("\n"))
				return ev, nil
			}
			ev = SSEEvent{}
			continue
		}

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
		}
	}
}

// WireEvent is the decoded OpenCode v2.2.6 V2Event SSE JSON frame.
type WireEvent struct {
	ID   string          `json:"id,omitempty"`
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
	Raw  json.RawMessage `json:"-"`
}

// DecodeWireEvent unmarshals an SSE data payload into an OpenCode v2 WireEvent.
func DecodeWireEvent(data []byte) (WireEvent, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return WireEvent{}, fmt.Errorf("empty sse event payload")
	}
	var env struct {
		ID   string          `json:"id"`
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return WireEvent{}, err
	}
	if env.Type == "" {
		return WireEvent{}, fmt.Errorf("sse event missing type field")
	}
	rawCopy := append(json.RawMessage(nil), trimmed...)
	return WireEvent{
		ID:   env.ID,
		Type: env.Type,
		Data: env.Data,
		Raw:  rawCopy,
	}, nil
}

// EventStream wraps an active GET /api/event HTTP response stream.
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

// ServerInfo is returned by GET /api/info.
type ServerInfo struct {
	Version  string   `json:"version"`
	PID      int      `json:"pid"`
	Hostname string   `json:"hostname,omitempty"`
	URLs     []string `json:"urls"`
	Paths    struct {
		Tmp string `json:"tmp"`
	} `json:"paths"`
}

// ConfigEntry represents one entry returned by GET /api/config.
type ConfigEntry struct {
	Type string          `json:"type"`
	Path string          `json:"path,omitempty"`
	Info json.RawMessage `json:"info,omitempty"`
}

// ModelInfo describes one model entry returned by GET /api/model.
type ModelInfo struct {
	ID         string `json:"id"`
	ModelID    string `json:"modelID"`
	ProviderID string `json:"providerID"`
	Name       string `json:"name"`
	Package    string `json:"package,omitempty"`
	Status     string `json:"status,omitempty"`
	Enabled    bool   `json:"enabled"`
}

// LocationRef matches OpenCode v2 Location.PublicRef.
type LocationRef struct {
	Directory string `json:"directory"`
}

// ModelRef matches OpenCode v2 Model.Ref (both providerID and id are required).
type ModelRef struct {
	ProviderID string `json:"providerID"`
	ID         string `json:"id"`
	Variant    string `json:"variant,omitempty"`
}

// TokenUsageInfo matches OpenCode v2 TokenUsage.Info.
type TokenUsageInfo struct {
	Input     float64 `json:"input"`
	Output    float64 `json:"output"`
	Reasoning float64 `json:"reasoning"`
	Cache     *struct {
		Read    float64 `json:"read"`
		Write   float64 `json:"write"`
		Write5m float64 `json:"write_5m,omitempty"`
		Write1h float64 `json:"write_1h,omitempty"`
	} `json:"cache,omitempty"`
}

// SessionInfo matches OpenCode v2 Session.Info returned inside {"data": SessionInfo}.
type SessionInfo struct {
	ID          string           `json:"id"`
	ParentID    string           `json:"parentID,omitempty"`
	Title       string           `json:"title,omitempty"`
	Model       *ModelRef        `json:"model,omitempty"`
	Cost        float64          `json:"cost,omitempty"`
	Tokens      *TokenUsageInfo  `json:"tokens,omitempty"`
	Outcome     string           `json:"outcome,omitempty"`
	Permissions []PermissionRule `json:"permissions,omitempty"`
	Location    *LocationRef     `json:"location,omitempty"`
}

// CreateSessionReq is the payload for POST /api/session.
type CreateSessionReq struct {
	ID          string           `json:"id,omitempty"`
	ParentID    string           `json:"parentID,omitempty"`
	Title       string           `json:"title,omitempty"`
	Agent       string           `json:"agent,omitempty"`
	Model       *ModelRef        `json:"model,omitempty"`
	Location    *LocationRef     `json:"location,omitempty"`
	Permissions []PermissionRule `json:"permissions,omitempty"`
}

// PostPromptReq is the payload for POST /api/session/{sessionID}/prompt.
type PostPromptReq struct {
	ID       string `json:"id,omitempty"`
	Text     string `json:"text"`
	Delivery string `json:"delivery,omitempty"` // "steer" | "queue"
	Resume   *bool  `json:"resume,omitempty"`
}

// PostPromptResp is the data payload returned by POST /api/session/{sessionID}/prompt.
type PostPromptResp struct {
	ID        string `json:"id"`
	SessionID string `json:"sessionID"`
	Delivery  string `json:"delivery"`
}

// PermissionReplyReq is the payload for POST /api/session/{sessionID}/permission/{requestID}/reply.
type PermissionReplyReq struct {
	Decision string `json:"decision"` // "once" | "always" | "reject"
	Message  string `json:"message,omitempty"`
}

// ForkSessionReq is the payload for POST /api/session/{sessionID}/fork.
type ForkSessionReq struct {
	Before string `json:"before,omitempty"`
}

// Client is a pure-stdlib HTTP/SSE client for the OpenCode v2.2.6 server API.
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

// CloseIdleConnections closes any idle pooled connections held by the RPC and SSE clients.
func (c *Client) CloseIdleConnections() {
	if c == nil {
		return
	}
	if c.rpcClient != nil {
		c.rpcClient.CloseIdleConnections()
	}
	if c.sseClient != nil {
		c.sseClient.CloseIdleConnections()
	}
}

func trimBaseURL(baseURL string) string {
	return strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

func applyBasicAuth(req *http.Request, password string) {
	if password != "" {
		req.SetBasicAuth(serverAuthUser, password)
	}
}

func sanitizeSecret(s, secret string) string {
	if secret == "" || s == "" {
		return s
	}
	out := strings.ReplaceAll(s, secret, "[REDACTED]")
	basic := base64.StdEncoding.EncodeToString([]byte(serverAuthUser + ":" + secret))
	if basic != "" {
		out = strings.ReplaceAll(out, basic, "[REDACTED]")
	}
	return out
}

func appendLocationDirectoryQuery(rawURL, dir string) string {
	if strings.TrimSpace(dir) == "" {
		return rawURL
	}
	absDir := dir
	if a, err := filepath.Abs(dir); err == nil {
		absDir = a
	}
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + "location[directory]=" + url.QueryEscape(absDir)
}

func readErrorBody(r io.Reader, secret string) string {
	if r == nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(r, 4096))
	return sanitizeSecret(strings.TrimSpace(string(b)), secret)
}

func isJSONContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	return strings.HasPrefix(ct, "application/json") || strings.Contains(ct, "+json")
}

// Info calls GET /api/info and validates a genuine JSON ServerInfo response (rejecting HTML SPA fallbacks).
func (c *Client) Info(ctx context.Context, baseURL, password string) (ServerInfo, error) {
	u := trimBaseURL(baseURL) + "/api/info"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return ServerInfo{}, err
	}
	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return ServerInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return ServerInfo{}, fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode != http.StatusOK {
		return ServerInfo{}, fmt.Errorf("api info: status %d (%s)", resp.StatusCode, readErrorBody(resp.Body, password))
	}
	if !isJSONContentType(resp.Header.Get("Content-Type")) {
		return ServerInfo{}, fmt.Errorf("api info: unexpected content-type %q", resp.Header.Get("Content-Type"))
	}
	var info ServerInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return ServerInfo{}, fmt.Errorf("decode api info: %w", err)
	}
	if strings.TrimSpace(info.Version) == "" {
		return ServerInfo{}, fmt.Errorf("api info: empty version field")
	}
	return info, nil
}

// Health verifies server readiness via GET /api/info.
func (c *Client) Health(ctx context.Context, baseURL, password string) error {
	_, err := c.Info(ctx, baseURL, password)
	return err
}

// GetConfig calls GET /api/config (optionally scoped by location[directory]).
func (c *Client) GetConfig(ctx context.Context, baseURL, password, workDir string) ([]ConfigEntry, error) {
	u := appendLocationDirectoryQuery(trimBaseURL(baseURL)+"/api/config", workDir)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get config: status %d (%s)", resp.StatusCode, readErrorBody(resp.Body, password))
	}
	var entries []ConfigEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode get config: %w", err)
	}
	return entries, nil
}

// ListModels calls GET /api/model and returns the catalog entries.
func (c *Client) ListModels(ctx context.Context, baseURL, password, workDir string) ([]ModelInfo, error) {
	u := appendLocationDirectoryQuery(trimBaseURL(baseURL)+"/api/model", workDir)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list models: status %d (%s)", resp.StatusCode, readErrorBody(resp.Body, password))
	}
	var env struct {
		Data []ModelInfo `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&env); err != nil {
		return nil, fmt.Errorf("decode list models: %w", err)
	}
	return env.Data, nil
}

// CreateSession calls POST /api/session.
func (c *Client) CreateSession(ctx context.Context, baseURL, password string, in CreateSessionReq) (SessionInfo, error) {
	u := trimBaseURL(baseURL) + "/api/session"
	if in.Location != nil && in.Location.Directory != "" {
		if absDir, err := filepath.Abs(in.Location.Directory); err == nil {
			loc := *in.Location
			loc.Directory = absDir
			in.Location = &loc
		}
	}
	payload, err := json.Marshal(in)
	if err != nil {
		return SessionInfo{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return SessionInfo{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return SessionInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return SessionInfo{}, fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionInfo{}, fmt.Errorf("create session: status %d (%s)", resp.StatusCode, readErrorBody(resp.Body, password))
	}
	var env struct {
		Data SessionInfo `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&env); err != nil {
		return SessionInfo{}, fmt.Errorf("decode create session response: %w", err)
	}
	if env.Data.ID == "" {
		return SessionInfo{}, fmt.Errorf("create session: empty session id returned")
	}
	return env.Data, nil
}

// GetSession calls GET /api/session/{sessionID}.
func (c *Client) GetSession(ctx context.Context, baseURL, password, sessionID string) (SessionInfo, error) {
	u := trimBaseURL(baseURL) + "/api/session/" + url.PathEscape(sessionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return SessionInfo{}, err
	}
	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return SessionInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return SessionInfo{}, fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode == http.StatusNotFound {
		return SessionInfo{}, ErrSessionNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionInfo{}, fmt.Errorf("get session %q: status %d (%s)", sessionID, resp.StatusCode, readErrorBody(resp.Body, password))
	}
	var env struct {
		Data SessionInfo `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&env); err != nil {
		return SessionInfo{}, fmt.Errorf("decode get session response: %w", err)
	}
	if env.Data.ID == "" {
		env.Data.ID = sessionID
	}
	return env.Data, nil
}

// SubscribeEvents opens GET /api/event and returns once HTTP 200 headers are received,
// ensuring the server has registered the SSE subscriber before subsequent POST calls.
func (c *Client) SubscribeEvents(ctx context.Context, baseURL, password string) (*EventStream, error) {
	u := trimBaseURL(baseURL) + "/api/event"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	applyBasicAuth(req, password)

	resp, err := c.sseClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		body := readErrorBody(resp.Body, password)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: %s", ErrUnauthorized, body)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := readErrorBody(resp.Body, password)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("subscribe events: status %d (%s)", resp.StatusCode, body)
	}
	return &EventStream{
		body:   resp.Body,
		reader: NewSSEReader(resp.Body),
	}, nil
}

// PostPrompt submits a prompt or mid-turn steer via POST /api/session/{sessionID}/prompt.
func (c *Client) PostPrompt(ctx context.Context, baseURL, password, sessionID string, in PostPromptReq) (PostPromptResp, error) {
	u := trimBaseURL(baseURL) + "/api/session/" + url.PathEscape(sessionID) + "/prompt"
	payload, err := json.Marshal(in)
	if err != nil {
		return PostPromptResp{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return PostPromptResp{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.sseClient.Do(req)
	if err != nil {
		return PostPromptResp{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return PostPromptResp{}, fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PostPromptResp{}, fmt.Errorf("post prompt: status %d (%s)", resp.StatusCode, readErrorBody(resp.Body, password))
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var env struct {
		Data PostPromptResp `json:"data"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &env)
	}
	return env.Data, nil
}

// InterruptSession calls POST /api/session/{sessionID}/interrupt to cooperatively interrupt an active turn.
func (c *Client) InterruptSession(ctx context.Context, baseURL, password, sessionID string) error {
	u := trimBaseURL(baseURL) + "/api/session/" + url.PathEscape(sessionID) + "/interrupt"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("interrupt session %q: status %d (%s)", sessionID, resp.StatusCode, readErrorBody(resp.Body, password))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	return nil
}

// ReplyPermission posts a permission decision to POST /api/session/{sessionID}/permission/{requestID}/reply.
func (c *Client) ReplyPermission(ctx context.Context, baseURL, password, sessionID, requestID string, in PermissionReplyReq) error {
	u := trimBaseURL(baseURL) + "/api/session/" + url.PathEscape(sessionID) + "/permission/" + url.PathEscape(requestID) + "/reply"
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("reply permission %q: status %d (%s)", requestID, resp.StatusCode, readErrorBody(resp.Body, password))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	return nil
}

// ForkSession calls POST /api/session/{sourceID}/fork without mutating the source session.
func (c *Client) ForkSession(ctx context.Context, baseURL, password, sourceID string, in ForkSessionReq) (SessionInfo, error) {
	u := trimBaseURL(baseURL) + "/api/session/" + url.PathEscape(sourceID) + "/fork"
	payload, err := json.Marshal(in)
	if err != nil {
		return SessionInfo{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return SessionInfo{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	applyBasicAuth(req, password)

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return SessionInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return SessionInfo{}, fmt.Errorf("%w: %s", ErrUnauthorized, readErrorBody(resp.Body, password))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionInfo{}, fmt.Errorf("fork session %q: status %d (%s)", sourceID, resp.StatusCode, readErrorBody(resp.Body, password))
	}
	var env struct {
		Data SessionInfo `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&env); err != nil {
		return SessionInfo{}, fmt.Errorf("decode fork session response: %w", err)
	}
	if env.Data.ID == "" {
		return SessionInfo{}, fmt.Errorf("fork session: empty session id returned")
	}
	return env.Data, nil
}
