package sandboxdriver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

const jsonRPCVersion = "2.0"

// WireMessage is the unified NDJSON JSON-RPC 2.0 envelope used on stdio.
// Requests carry Method + ID; notifications carry Method without ID; responses
// carry ID without Method plus either Result or Error.
type WireMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// IsRequest reports whether m is a JSON-RPC request expecting a response.
func (m WireMessage) IsRequest() bool {
	return m.Method != "" && len(bytes.TrimSpace(m.ID)) > 0 && !bytes.Equal(bytes.TrimSpace(m.ID), []byte("null"))
}

// IsNotification reports whether m is a JSON-RPC notification (no ID).
func (m WireMessage) IsNotification() bool {
	return m.Method != "" && (len(bytes.TrimSpace(m.ID)) == 0 || bytes.Equal(bytes.TrimSpace(m.ID), []byte("null")))
}

// IsResponse reports whether m is a JSON-RPC response carrying Result or Error.
func (m WireMessage) IsResponse() bool {
	return m.Method == "" && len(bytes.TrimSpace(m.ID)) > 0
}

// FrameReader reads bounded NDJSON JSON-RPC 2.0 frames from an io.Reader.
type FrameReader struct {
	br       *bufio.Reader
	maxBytes int
}

// NewFrameReader creates a bounded NDJSON reader. When maxBytes <= 0,
// DefaultMaxMessageBytes is used.
func NewFrameReader(r io.Reader, maxBytes int) *FrameReader {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMessageBytes
	}
	return &FrameReader{
		br:       bufio.NewReaderSize(r, 64*1024),
		maxBytes: maxBytes,
	}
}

// ReadMessage reads the next non-empty NDJSON JSON-RPC 2.0 message, enforcing
// the configured maximum line size to prevent unbounded memory growth.
func (fr *FrameReader) ReadMessage() (WireMessage, error) {
	for {
		line, err := fr.readBoundedLine()
		if err != nil {
			if errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) > 0 {
				var msg WireMessage
				if uerr := json.Unmarshal(bytes.TrimSpace(line), &msg); uerr != nil {
					return WireMessage{}, fmt.Errorf("decode json-rpc frame: %w", uerr)
				}
				return msg, nil
			}
			return WireMessage{}, err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var msg WireMessage
		if uerr := json.Unmarshal(trimmed, &msg); uerr != nil {
			return WireMessage{}, fmt.Errorf("decode json-rpc frame: %w", uerr)
		}
		return msg, nil
	}
}

func (fr *FrameReader) readBoundedLine() ([]byte, error) {
	var buf []byte
	for {
		frag, err := fr.br.ReadSlice('\n')
		if len(buf)+len(frag) > fr.maxBytes {
			// Fail closed immediately on overflow without blocking indefinitely
			// waiting for a newline on a stalled or malicious stream.
			return nil, fmt.Errorf("%w: json-rpc frame exceeds %d bytes", ErrLimitExceeded, fr.maxBytes)
		}
		buf = append(buf, frag...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, err
	}
}

// FrameWriter serializes NDJSON JSON-RPC 2.0 frames safely across goroutines.
type FrameWriter struct {
	mu       sync.Mutex
	w        io.Writer
	maxBytes int
}

// NewFrameWriter creates a concurrency-safe NDJSON writer.
func NewFrameWriter(w io.Writer, maxBytes int) *FrameWriter {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMessageBytes
	}
	return &FrameWriter{
		w:        w,
		maxBytes: maxBytes,
	}
}

// WriteRequest marshals and writes a single JSON-RPC 2.0 request line.
func (fw *FrameWriter) WriteRequest(id int64, method string, params any) error {
	rawID, err := json.Marshal(id)
	if err != nil {
		return err
	}
	var rawParams json.RawMessage
	if params != nil {
		b, merr := json.Marshal(params)
		if merr != nil {
			return fmt.Errorf("marshal params for %s: %w", method, merr)
		}
		rawParams = b
	}
	return fw.writeMessage(WireMessage{
		JSONRPC: jsonRPCVersion,
		ID:      rawID,
		Method:  method,
		Params:  rawParams,
	})
}

// WriteNotification marshals and writes a single JSON-RPC 2.0 notification line.
func (fw *FrameWriter) WriteNotification(method string, params any) error {
	var rawParams json.RawMessage
	if params != nil {
		b, merr := json.Marshal(params)
		if merr != nil {
			return fmt.Errorf("marshal notification %s: %w", method, merr)
		}
		rawParams = b
	}
	return fw.writeMessage(WireMessage{
		JSONRPC: jsonRPCVersion,
		Method:  method,
		Params:  rawParams,
	})
}

// WriteResponse marshals and writes a single JSON-RPC 2.0 response line.
func (fw *FrameWriter) WriteResponse(id json.RawMessage, result any, rpcErr *RPCError) error {
	msg := WireMessage{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Error:   rpcErr,
	}
	if rpcErr == nil {
		if result == nil {
			msg.Result = json.RawMessage(`{}`)
		} else {
			b, merr := json.Marshal(result)
			if merr != nil {
				return fmt.Errorf("marshal result: %w", merr)
			}
			msg.Result = b
		}
	}
	return fw.writeMessage(msg)
}

func (fw *FrameWriter) writeMessage(msg WireMessage) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(b)+1 > fw.maxBytes {
		return fmt.Errorf("%w: outgoing json-rpc frame (%d bytes) exceeds max %d bytes", ErrLimitExceeded, len(b)+1, fw.maxBytes)
	}
	b = append(b, '\n')

	fw.mu.Lock()
	defer fw.mu.Unlock()
	_, werr := fw.w.Write(b)
	return werr
}
