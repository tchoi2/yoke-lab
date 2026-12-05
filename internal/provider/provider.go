package provider

import (
	"context"
	"encoding/json"

	"github.com/tchoi2/tawl/internal/store"
)

type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

type StreamCallbacks struct {
	OnTextDelta    func(delta string)
	OnThoughtDelta func(delta string)
}

type GenerateRequest struct {
	Model           string
	Effort          string
	MaxOutputTokens int
	TimeoutSec      int
	SystemPrompt    string
	Messages        []store.Message
	BlobResolver    func(sha256 string) (mimeType string, data []byte, err error)
	Tools           []ToolSpec
	OutputSchema    json.RawMessage
}

type GenerateResult struct {
	Parts        []store.MessagePart
	InputTokens  int
	CachedTokens int
	OutputTokens int
	CostUSD      float64
}

type Provider interface {
	GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error)
	ContextWindow(model string) int
}
