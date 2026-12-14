package authz

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	KindLocal  = "local"
	KindAgent  = "agent"
	KindSystem = "system"

	VisibilityPrivate  = "private"
	VisibilitySharedRO = "shared_ro"
	VisibilityShared   = "shared"
)

// Verb represents the access level requested on a control-plane object.
type Verb string

const (
	VerbRead  Verb = "read"
	VerbWrite Verb = "write"
)

// ErrForbidden is returned by Can when a principal is not authorized for verb on obj.
var ErrForbidden = errors.New("forbidden")

// Principal is the server-derived caller identity attached to every request context.
//
// Format of String():
//   - "local:uid=<N>" for a local human owner
//   - "agent:<id>" for an agent caller acting on behalf of ActsFor (its owner_principal)
//   - "system" for internal daemon jobs (scheduler, reconciler)
type Principal struct {
	Kind    string // "local" | "agent" | "system"
	ID      string // "uid=<N>" for local, "<agentID>" for agent, "" for system
	ActsFor string // owner_principal acted for; empty for system or unresolved agent
	Reason  string // optional server-side detection provenance (e.g. "header_agent_token")
}

// DaemonOwner returns the canonical local owner principal string for the current daemon OS UID.
func DaemonOwner() string {
	return fmt.Sprintf("local:uid=%d", os.Getuid())
}

// LocalUID constructs a human Principal for a local OS UID.
func LocalUID(uid int) Principal {
	id := fmt.Sprintf("uid=%d", uid)
	raw := KindLocal + ":" + id
	return Principal{
		Kind:    KindLocal,
		ID:      id,
		ActsFor: raw,
	}
}

// Agent constructs an agent Principal acting on behalf of ownerPrincipal.
// When ownerPrincipal is empty (e.g. unresolved agent marker), Can fails closed on private objects.
func Agent(agentID, ownerPrincipal, reason string) Principal {
	return Principal{
		Kind:    KindAgent,
		ID:      strings.TrimSpace(agentID),
		ActsFor: strings.TrimSpace(ownerPrincipal),
		Reason:  strings.TrimSpace(reason),
	}
}

// System constructs the internal daemon system Principal (reconciler, scheduler).
func System() Principal {
	return Principal{Kind: KindSystem}
}

// String returns the canonical "<kind>:<id>" (or "system") principal identifier.
func (p Principal) String() string {
	switch p.Kind {
	case KindSystem:
		return KindSystem
	case KindLocal:
		if p.ID != "" {
			return KindLocal + ":" + p.ID
		}
		return DaemonOwner()
	case KindAgent:
		if p.ID != "" {
			return KindAgent + ":" + p.ID
		}
		return KindAgent + ":unknown"
	default:
		if p.Kind != "" && p.ID != "" {
			return p.Kind + ":" + p.ID
		}
		return p.Kind
	}
}

// IsAgent reports whether p represents an agent caller.
func (p Principal) IsAgent() bool {
	return p.Kind == KindAgent
}

// IsSystem reports whether p represents an internal daemon system job.
func (p Principal) IsSystem() bool {
	return p.Kind == KindSystem
}

// EffectiveOwner returns the owner_principal that p acts for:
//   - local:uid=N -> "local:uid=N"
//   - agent:<id>  -> p.ActsFor (the owning human's principal, or "" if unresolved)
//   - system      -> "" (Can allows system to act for any object's owner)
func (p Principal) EffectiveOwner() string {
	switch p.Kind {
	case KindLocal:
		if s := strings.TrimSpace(p.ActsFor); s != "" {
			return s
		}
		return p.String()
	case KindAgent:
		return strings.TrimSpace(p.ActsFor)
	case KindSystem:
		return ""
	default:
		if s := strings.TrimSpace(p.ActsFor); s != "" {
			return s
		}
		return ""
	}
}

// Object describes the ownership and visibility attributes of a persistent control-plane resource.
type Object struct {
	Kind           string // "agent" | "session" | "schedule" | "task" | "approval" | "workspace" | "environment"
	ID             string
	OwnerPrincipal string
	Visibility     string // "private" | "shared_ro" | "shared" (empty defaults to "private")
}

// NormalizeVisibility validates and normalizes a visibility value, defaulting to "private".
func NormalizeVisibility(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case VisibilityShared:
		return VisibilityShared
	case VisibilitySharedRO:
		return VisibilitySharedRO
	default:
		return VisibilityPrivate
	}
}

// Can is the single canonical authorization gate for yoke state objects.
//
// Rules:
//   - system: allowed (acts for the object's owner).
//   - human owner (local:uid=N): allowed when EffectiveOwner() == obj.OwnerPrincipal.
//   - agent:<id> acting for owner: allowed on any object whose OwnerPrincipal equals
//     the owner it acts for (all agents and sessions of the same human).
//   - Any principal (human or agent): allowed to read (VerbRead) another owner's object
//     when its visibility is "shared" or "shared_ro".
//   - All other combinations fail closed with ErrForbidden.
func Can(p Principal, verb Verb, obj Object) error {
	if p.Kind == KindSystem {
		return nil
	}
	objOwner := strings.TrimSpace(obj.OwnerPrincipal)
	vis := NormalizeVisibility(obj.Visibility)
	callerOwner := p.EffectiveOwner()

	if callerOwner != "" && objOwner != "" && callerOwner == objOwner {
		return nil
	}
	if verb == VerbRead && (vis == VisibilityShared || vis == VisibilitySharedRO) {
		return nil
	}
	objKind := strings.TrimSpace(obj.Kind)
	if objKind == "" {
		objKind = "object"
	}
	return fmt.Errorf("%w: principal %s cannot %s %s %q", ErrForbidden, p.String(), verb, objKind, obj.ID)
}

type principalCtxKey struct{}

// WithPrincipal attaches a server-derived Principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFromContext retrieves the Principal previously attached to ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}
