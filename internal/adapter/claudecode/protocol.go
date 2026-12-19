package claudecode

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/tchoi2/yoke/internal/adapter"
)

// MaxLineBytes is the 16 MB ceiling for a single NDJSON wire frame so large tool
// outputs never trip bufio.Scanner's 64 KB token limit while preventing unbounded OOM.
const MaxLineBytes = 16 * 1024 * 1024

var ErrLineTooLong = errors.New("ndjson line exceeds 16 MiB limit")

// NDJSONReader reads newline-delimited JSON frames up to MaxLineBytes per line.
type NDJSONReader struct {
	r        *bufio.Reader
	maxBytes int
}

// NewNDJSONReader creates a bounded NDJSON reader with a 16 MiB default line cap.
func NewNDJSONReader(r io.Reader) *NDJSONReader {
	return &NDJSONReader{
		r:        bufio.NewReaderSize(r, 64*1024),
		maxBytes: MaxLineBytes,
	}
}

// ReadLine returns the next non-empty trimmed NDJSON line.
// Returns io.EOF when the underlying stream ends cleanly.
func (nr *NDJSONReader) ReadLine() ([]byte, error) {
	for {
		var buf []byte
		for {
			frag, err := nr.r.ReadSlice('\n')
			if len(frag) > 0 {
				if len(buf)+len(frag) > nr.maxBytes {
					// Drain remainder of the oversized line if possible, then report error.
					if errors.Is(err, bufio.ErrBufferFull) {
						for errors.Is(err, bufio.ErrBufferFull) {
							_, err = nr.r.ReadSlice('\n')
						}
					}
					return nil, ErrLineTooLong
				}
				buf = append(buf, frag...)
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					trimmed := bytes.TrimSpace(buf)
					if len(trimmed) > 0 {
						return trimmed, nil
					}
					return nil, io.EOF
				}
				return nil, err
			}
			break
		}
		trimmed := bytes.TrimSpace(buf)
		if len(trimmed) == 0 {
			continue
		}
		return trimmed, nil
	}
}

// WireFrame is the envelope decoded from any Claude Code stream-json stdout line.
type WireFrame struct {
	Type      string          `json:"type"`
	Subtype   string          `json:"subtype,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	RequestID string          `json:"request_id,omitempty"`
	Raw       json.RawMessage `json:"-"`
}

// SystemInitFrame represents {"type":"system","subtype":"init",...}.
type SystemInitFrame struct {
	Type           string `json:"type"`
	Subtype        string `json:"subtype"`
	SessionID      string `json:"session_id"`
	Model          string `json:"model,omitempty"`
	Cwd            string `json:"cwd,omitempty"`
	PermissionMode string `json:"permissionMode,omitempty"`
}

// WireCacheCreation breaks down ephemeral prompt cache write tokens.
type WireCacheCreation struct {
	Ephemeral5mInputTokens int64 `json:"ephemeral_5m_input_tokens"`
	Ephemeral1hInputTokens int64 `json:"ephemeral_1h_input_tokens"`
}

// WireUsage matches Claude Code's usage object on assistant messages and result frames.
type WireUsage struct {
	InputTokens              int64              `json:"input_tokens"`
	OutputTokens             int64              `json:"output_tokens"`
	CacheReadInputTokens     int64              `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int64              `json:"cache_creation_input_tokens"`
	CacheCreation            *WireCacheCreation `json:"cache_creation,omitempty"`
}

// ContentBlock represents an element inside message.content.
type ContentBlock struct {
	Type      string          `json:"type"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Text      string          `json:"text,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   json.RawMessage `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
}

// AssistantMessage represents the nested message on {"type":"assistant",...}.
type AssistantMessage struct {
	ID      string         `json:"id,omitempty"`
	Role    string         `json:"role,omitempty"`
	Model   string         `json:"model,omitempty"`
	Content []ContentBlock `json:"content,omitempty"`
	Usage   *WireUsage     `json:"usage,omitempty"`
}

// AssistantFrame represents {"type":"assistant","message":{...}}.
type AssistantFrame struct {
	Type         string           `json:"type"`
	SessionID    string           `json:"session_id,omitempty"`
	CostUSD      float64          `json:"cost_usd,omitempty"`
	TotalCostUSD float64          `json:"total_cost_usd,omitempty"`
	Message      AssistantMessage `json:"message"`
}

// UserFrame represents {"type":"user","message":{...}}.
type UserFrame struct {
	Type      string `json:"type"`
	SessionID string `json:"session_id,omitempty"`
	Message   struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"message"`
}

// ControlRequestBody is the nested request object on {"type":"control_request",...}.
type ControlRequestBody struct {
	Subtype  string          `json:"subtype"`
	ToolName string          `json:"tool_name,omitempty"`
	Input    json.RawMessage `json:"input,omitempty"`
}

// ControlRequestFrame represents an inbound or outbound control_request.
type ControlRequestFrame struct {
	Type      string             `json:"type"`
	RequestID string             `json:"request_id"`
	Request   ControlRequestBody `json:"request"`
}

// ControlResponseBody is the nested response object on {"type":"control_response",...}.
type ControlResponseBody struct {
	Subtype   string          `json:"subtype"`
	RequestID string          `json:"request_id"`
	Response  json.RawMessage `json:"response,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// ControlResponseFrame represents an inbound or outbound control_response.
type ControlResponseFrame struct {
	Type     string              `json:"type"`
	Response ControlResponseBody `json:"response"`
}

// ResultFrame represents {"type":"result",...} emitted at the end of a turn.
type ResultFrame struct {
	Type              string                     `json:"type"`
	Subtype           string                     `json:"subtype"`
	IsError           bool                       `json:"is_error"`
	Result            string                     `json:"result"`
	SessionID         string                     `json:"session_id"`
	DurationMS        int64                      `json:"duration_ms"`
	DurationAPIMS     int64                      `json:"duration_api_ms"`
	TotalCostUSD      float64                    `json:"total_cost_usd"`
	Usage             *WireUsage                 `json:"usage,omitempty"`
	ModelUsage        map[string]json.RawMessage `json:"modelUsage,omitempty"`
	PermissionDenials json.RawMessage            `json:"permission_denials,omitempty"`
}

// DecodeWireFrame parses the outer envelope and preserves the exact raw JSON bytes.
func DecodeWireFrame(line []byte) (WireFrame, error) {
	var f WireFrame
	if err := json.Unmarshal(line, &f); err != nil {
		return WireFrame{}, err
	}
	f.Raw = append(json.RawMessage(nil), line...)
	return f, nil
}

// EncodeUserMessage encodes a user NDJSON line for stdin.
func EncodeUserMessage(content string) ([]byte, error) {
	payload := struct {
		Type    string `json:"type"`
		Message struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"message"`
	}{
		Type: "user",
	}
	payload.Message.Role = "user"
	payload.Message.Content = content
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// EncodeUserMessageBlocks encodes a user NDJSON line whose content is one text content block
// per entry in blocks (the stream-json input accepts the Anthropic content-block array), so a
// control-plane notice reaches the model as its own block. A single block keeps the plain
// string form.
func EncodeUserMessageBlocks(blocks []string) ([]byte, error) {
	var texts []string
	for _, b := range blocks {
		if strings.TrimSpace(b) != "" {
			texts = append(texts, b)
		}
	}
	if len(texts) <= 1 {
		return EncodeUserMessage(strings.Join(texts, ""))
	}
	type textBlock struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	content := make([]textBlock, 0, len(texts))
	for _, t := range texts {
		content = append(content, textBlock{Type: "text", Text: t})
	}
	payload := struct {
		Type    string `json:"type"`
		Message struct {
			Role    string      `json:"role"`
			Content []textBlock `json:"content"`
		} `json:"message"`
	}{Type: "user"}
	payload.Message.Role = "user"
	payload.Message.Content = content
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// EncodeControlInterrupt encodes a control_request interrupt frame for stdin.
func EncodeControlInterrupt(requestID string) ([]byte, error) {
	frame := ControlRequestFrame{
		Type:      "control_request",
		RequestID: requestID,
		Request: ControlRequestBody{
			Subtype: "interrupt",
		},
	}
	b, err := json.Marshal(frame)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// EncodePermissionResponse encodes a control_response answering a can_use_tool request.
func EncodePermissionResponse(requestID string, dec adapter.PermissionDecision, origInput json.RawMessage) ([]byte, error) {
	var inner any
	switch dec.Behavior {
	case adapter.PermissionAllow:
		upd := dec.UpdatedInput
		if len(upd) == 0 {
			upd = origInput
		}
		if len(upd) == 0 {
			upd = json.RawMessage("{}")
		}
		inner = struct {
			Behavior     string          `json:"behavior"`
			UpdatedInput json.RawMessage `json:"updatedInput"`
		}{
			Behavior:     "allow",
			UpdatedInput: upd,
		}
	case adapter.PermissionDeny:
		msg := dec.Reason
		if msg == "" {
			msg = "Permission denied by operator"
		}
		inner = struct {
			Behavior string `json:"behavior"`
			Message  string `json:"message"`
		}{
			Behavior: "deny",
			Message:  msg,
		}
	default:
		return nil, fmt.Errorf("invalid permission behavior %q", dec.Behavior)
	}

	innerBytes, err := json.Marshal(inner)
	if err != nil {
		return nil, err
	}
	frame := ControlResponseFrame{
		Type: "control_response",
		Response: ControlResponseBody{
			Subtype:   "success",
			RequestID: requestID,
			Response:  innerBytes,
		},
	}
	b, err := json.Marshal(frame)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
