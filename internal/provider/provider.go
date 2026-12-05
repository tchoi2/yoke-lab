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

type ProviderStatus struct {
	Name       string `json:"name"`       // "local", "gemini", "anthropic", "openai", or custom
	Kind       string `json:"kind"`       // "openai" | "gemini" | "anthropic"
	BaseURL    string `json:"base_url"`
	Configured bool   `json:"configured"` // true if API key is present or local server reachable
	Detail     string `json:"detail,omitempty"`
}

type Provider interface {
	GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error)
	ContextWindow(model string) int
}

// CatalogProvider is an optional extension implemented by RouterProvider to expose dynamic models & provider health.
type CatalogProvider interface {
	Provider
	CatalogModels() []ModelSpec
	ProviderStatuses() []ProviderStatus
	PreferredModel(configuredDefault string) string
}
