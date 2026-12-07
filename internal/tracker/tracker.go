package tracker

import (
	"context"
	"fmt"
	"strings"

	"github.com/tchoi2/tawl/internal/store"
)

// DomainEvent carries a Layer B lifecycle event across the one-way TrackerLink seam.
type DomainEvent struct {
	Type          string               `json:"type"`
	AgentID       string               `json:"agent_id"`
	TaskID        string               `json:"task_id,omitempty"`
	SessionID     string               `json:"session_id,omitempty"`
	Outcome       string               `json:"outcome,omitempty"`
	Report        string               `json:"report,omitempty"`
	ExternalLinks []store.ExternalLink `json:"external_links,omitempty"`
}

// TrackerLink is the pluggable zero-token Layer A connector interface.
// The control plane invokes OnEvent from domain events via plain API calls;
// agents hold no ticket-editing tools by default.
type TrackerLink interface {
	Name() string
	OnEvent(ctx context.Context, ev DomainEvent) error
}

// Noop is the default TrackerLink ("none") used when no external tracker is configured.
type Noop struct{}

func (Noop) Name() string { return "none" }

func (Noop) OnEvent(context.Context, DomainEvent) error { return nil }

// New constructs a TrackerLink connector by name. M1b ships only the "none" default.
func New(kind string) (TrackerLink, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "none":
		return Noop{}, nil
	default:
		return nil, fmt.Errorf("unsupported tracker connector %q (only \"none\" is supported in M1b)", kind)
	}
}
