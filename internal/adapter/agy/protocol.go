package agy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	// MaxNDJSONLineBytes caps any single stdout NDJSON line read from agy so
	// hostile or runaway output can never OOM the control-plane daemon.
	MaxNDJSONLineBytes = 2 * 1024 * 1024

	// MaxRawPayloadBytes caps RawPayload attached to normalized C6 events.
	MaxRawPayloadBytes = 16 * 1024

	// MaxToolPreviewBytes caps tool parameter/output/error strings stored in C6 event payloads.
	MaxToolPreviewBytes = 4 * 1024

	// MaxReportAccumBytes caps the in-memory streaming assistant text accumulator
	// before adapter.CapReport trims it to ReportCapBytes.
	MaxReportAccumBytes = 64 * 1024

	// MaxMalformedLines bounds consecutive/total malformed stdout lines before failing the turn.
	MaxMalformedLines = 32
)

// ErrLineTooLarge is returned by BoundedLineReader when a single line exceeds MaxBytes.
var ErrLineTooLarge = errors.New("stream-json line exceeds maximum allowed size")

// UserInputFrame is the NDJSON envelope written to `agy --input-format stream-json` stdin.
type UserInputFrame struct {
	Event   string           `json:"event"`
	Message UserInputMessage `json:"message"`
}

// UserInputMessage carries the user turn content.
type UserInputMessage struct {
	Role    string `json:"role,omitempty"`
	Content string `json:"content"`
}

// EncodeUserMessage serializes one NDJSON user turn line for agy stdin.
func EncodeUserMessage(content string) ([]byte, error) {
	if strings.TrimSpace(content) == "" {
		return nil, fmt.Errorf("encode user message: empty content")
	}
	b, err := json.Marshal(UserInputFrame{
		Event: "user",
		Message: UserInputMessage{
			Role:    "user",
			Content: content,
		},
	})
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WireUsage matches the usage object emitted in `step_update` (per-step) and `result` (cumulative).
type WireUsage struct {
	InputTokens     int64 `json:"input_tokens"`
	OutputTokens    int64 `json:"output_tokens"`
	ThinkingTokens  int64 `json:"thinking_tokens"`
	CacheReadTokens int64 `json:"cache_read_tokens"`
	TotalTokens     int64 `json:"total_tokens"`
}

// WireInitPayload holds the `init` payload emitted once when agy starts.
type WireInitPayload struct {
	Model          string   `json:"model"`
	Cwd            string   `json:"cwd"`
	Tools          []string `json:"tools"`
	PermissionMode string   `json:"permission_mode"`
}

// WireToolError holds error details on a failed or denied tool step.
type WireToolError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// WireToolInfo holds tool execution details on a `step_type: "tool"` step_update.
type WireToolInfo struct {
	Name       string          `json:"name"`
	Parameters json.RawMessage `json:"parameters,omitempty"`
	Output     string          `json:"output,omitempty"`
	Error      *WireToolError  `json:"error,omitempty"`
}

// WireStepUpdate holds one `step_update` event payload.
type WireStepUpdate struct {
	ConversationID  string        `json:"conversation_id"`
	StepIndex       int           `json:"step_index"`
	State           string        `json:"state"`
	StepType        string        `json:"step_type"`
	TextDelta       string        `json:"text_delta,omitempty"`
	ToolName        string        `json:"tool_name,omitempty"`
	ToolInfo        *WireToolInfo `json:"tool_info,omitempty"`
	DurationSeconds float64       `json:"duration_seconds,omitempty"`
	Usage           *WireUsage    `json:"usage,omitempty"`
}

// WireResult holds the terminal `result` payload emitted at the end of each turn.
type WireResult struct {
	ConversationID  string     `json:"conversation_id"`
	Status          string     `json:"status"`
	Response        string     `json:"response"`
	Error           string     `json:"error,omitempty"`
	FinishedReason  string     `json:"finished_reason,omitempty"`
	DurationSeconds float64    `json:"duration_seconds,omitempty"`
	NumTurns        int        `json:"num_turns,omitempty"`
	Usage           *WireUsage `json:"usage,omitempty"`
}

// WireFrame is the top-level NDJSON event read from `agy --output-format stream-json`.
type WireFrame struct {
	Event          string           `json:"event"`
	ConversationID string           `json:"conversation_id,omitempty"`
	Init           *WireInitPayload `json:"init,omitempty"`
	StepUpdate     *WireStepUpdate  `json:"step_update,omitempty"`
	Result         *WireResult      `json:"result,omitempty"`
	Raw            json.RawMessage  `json:"-"`
}

// EffectiveConversationID extracts the conversation_id carried by the event, if any.
func (f WireFrame) EffectiveConversationID() string {
	if f.ConversationID != "" {
		return f.ConversationID
	}
	if f.StepUpdate != nil && f.StepUpdate.ConversationID != "" {
		return f.StepUpdate.ConversationID
	}
	if f.Result != nil && f.Result.ConversationID != "" {
		return f.Result.ConversationID
	}
	return ""
}

// ParseWireFrame parses one trimmed NDJSON line into a WireFrame with a bounded RawPayload copy.
func ParseWireFrame(line []byte) (WireFrame, error) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return WireFrame{}, fmt.Errorf("empty line")
	}
	var wf WireFrame
	if err := json.Unmarshal(trimmed, &wf); err != nil {
		return WireFrame{}, err
	}
	if wf.Event == "" {
		return WireFrame{}, fmt.Errorf("missing event field")
	}
	if len(trimmed) <= MaxRawPayloadBytes {
		wf.Raw = append(json.RawMessage(nil), trimmed...)
	}
	return wf, nil
}

// BoundedLineReader reads newline-delimited lines from r without ever buffering
// more than maxBytes per line. If a line exceeds maxBytes, the remainder of that
// line is drained and discarded and ErrLineTooLarge is returned.
type BoundedLineReader struct {
	br       *bufio.Reader
	maxBytes int
}

// NewBoundedLineReader constructs a BoundedLineReader with a cap of maxBytes per line.
func NewBoundedLineReader(r io.Reader, maxBytes int) *BoundedLineReader {
	if maxBytes <= 0 {
		maxBytes = MaxNDJSONLineBytes
	}
	bufSize := 64 * 1024
	if maxBytes < bufSize {
		bufSize = maxBytes
	}
	return &BoundedLineReader{
		br:       bufio.NewReaderSize(r, bufSize),
		maxBytes: maxBytes,
	}
}

// ReadLine returns the next line (without trailing \r\n). On EOF with no data it returns (nil, io.EOF).
// If a line exceeds maxBytes, it drains up to the next '\n' (or EOF) and returns (nil, ErrLineTooLarge).
func (r *BoundedLineReader) ReadLine() ([]byte, error) {
	var out []byte
	overflow := false
	for {
		frag, err := r.br.ReadSlice('\n')
		if !overflow {
			if len(out)+len(frag) > r.maxBytes {
				overflow = true
				out = nil
			} else {
				out = append(out, frag...)
			}
		}
		if err == nil {
			if overflow {
				return nil, ErrLineTooLarge
			}
			out = bytes.TrimRight(out, "\r\n")
			return out, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if overflow {
				return nil, ErrLineTooLarge
			}
			if len(out) == 0 {
				return nil, io.EOF
			}
			out = bytes.TrimRight(out, "\r\n")
			return out, nil
		}
		return nil, err
	}
}

// boundedTextAccumulator retains bounded head+tail bytes from streaming text deltas
// so hostile stdout can never grow unbounded in RAM while still preserving head/tail
// context for adapter.CapReport.
type boundedTextAccumulator struct {
	maxBytes  int
	head      bytes.Buffer
	tail      []byte
	totalSeen int
	truncated bool
}

func newBoundedTextAccumulator(maxBytes int) *boundedTextAccumulator {
	if maxBytes < 1024 {
		maxBytes = 1024
	}
	return &boundedTextAccumulator{maxBytes: maxBytes}
}

func (b *boundedTextAccumulator) WriteString(s string) {
	if s == "" {
		return
	}
	b.totalSeen += len(s)
	headCap := b.maxBytes / 4
	tailCap := b.maxBytes - headCap

	if !b.truncated {
		if b.head.Len()+len(s) <= b.maxBytes {
			_, _ = b.head.WriteString(s)
			return
		}
		// Transition from exact buffering to head+tail ring.
		combined := b.head.String() + s
		b.truncated = true
		b.head.Reset()
		_, _ = b.head.WriteString(truncateUTF8Head(combined, headCap))
		tailSlice := combined
		if len(tailSlice) > tailCap {
			tailSlice = tailSlice[len(tailSlice)-tailCap:]
		}
		b.tail = append(b.tail[:0], tailSlice...)
		return
	}

	if len(s) >= tailCap {
		b.tail = append(b.tail[:0], s[len(s)-tailCap:]...)
		return
	}
	b.tail = append(b.tail, s...)
	if len(b.tail) > tailCap {
		excess := len(b.tail) - tailCap
		copy(b.tail, b.tail[excess:])
		b.tail = b.tail[:tailCap]
	}
}

func (b *boundedTextAccumulator) String() string {
	if !b.truncated {
		return b.head.String()
	}
	tailStr := trimLeadingInvalidUTF8(string(b.tail))
	headStr := b.head.String()
	omitted := b.totalSeen - len(headStr) - len(tailStr)
	if omitted < 0 {
		omitted = 0
	}
	return fmt.Sprintf("%s\n\n[... truncated %d bytes ...]\n\n%s", headStr, omitted, tailStr)
}

func truncateUTF8Head(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func trimLeadingInvalidUTF8(s string) string {
	i := 0
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

func capStringPreview(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	return truncateUTF8Head(s, maxBytes) + "...[truncated]"
}
