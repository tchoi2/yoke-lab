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

// PricingKind classifies how a model's monetary cost is accounted against budgets.
type PricingKind string

const (
	// PricingTracked means the model has known per-token USD rates (or is local GPU compute).
	PricingTracked PricingKind = "tracked"
	// PricingCapacityBilled means the provider explicitly declared flat/capacity billing
	// (costTracked=false or billing="capacity"), counting as an explicit $0 against budgets.
	PricingCapacityBilled PricingKind = "capacity_billed"
	// PricingUntracked means the model has neither known per-token rates nor an explicit
	// capacity/flat declaration from the provider.
	PricingUntracked PricingKind = "untracked"
)

type GenerateResult struct {
	Parts               []store.MessagePart
	InputTokens         int
	CachedTokens        int
	OutputTokens        int
	CostUSD             float64
	PricingKind         PricingKind
	CostUntracked       bool
	CostUntrackedReason string
}

// PricingClassifier is an optional Provider extension for pre-turn/pre-spawn pricing classification.
type PricingClassifier interface {
	ClassifyModelPricing(ctx context.Context, model string) (PricingKind, string)
}

// ClassifyModelPricing returns the PricingKind and reason for model against provider p.
// Providers without explicit PricingClassifier support default to PricingTracked.
func ClassifyModelPricing(ctx context.Context, p Provider, model string) (PricingKind, string) {
	if p == nil {
		return PricingTracked, ""
	}
	if pc, ok := p.(PricingClassifier); ok {
		return pc.ClassifyModelPricing(ctx, model)
	}
	return PricingTracked, ""
}

type ProviderStatus struct {
	Name       string `json:"name"` // "local", "gemini", "anthropic", "openai", or custom
	Kind       string `json:"kind"` // "openai" | "gemini" | "anthropic"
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
