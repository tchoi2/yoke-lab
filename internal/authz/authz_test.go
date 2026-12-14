package authz

import (
	"context"
	"errors"
	"testing"
)

func TestCanRules(t *testing.T) {
	ownerA := LocalUID(1000)
	ownerB := LocalUID(2000)
	agentOfA := Agent("agt_a", ownerA.String(), "test")
	agentOfB := Agent("agt_b", ownerB.String(), "test")
	unresolvedAgent := Agent("", "", "header_agent_process")
	sys := System()

	privA := Object{Kind: "agent", ID: "agt_target_a", OwnerPrincipal: ownerA.String(), Visibility: VisibilityPrivate}
	privB := Object{Kind: "agent", ID: "agt_target_b", OwnerPrincipal: ownerB.String(), Visibility: VisibilityPrivate}
	sharedROB := Object{Kind: "agent", ID: "agt_shared_ro_b", OwnerPrincipal: ownerB.String(), Visibility: VisibilitySharedRO}
	sharedB := Object{Kind: "agent", ID: "agt_shared_b", OwnerPrincipal: ownerB.String(), Visibility: VisibilityShared}
	unowned := Object{Kind: "agent", ID: "agt_unowned", OwnerPrincipal: "", Visibility: VisibilityPrivate}

	cases := []struct {
		name    string
		p       Principal
		verb    Verb
		obj     Object
		wantErr bool
	}{
		// Human owner
		{"human owner reads own private", ownerA, VerbRead, privA, false},
		{"human owner writes own private", ownerA, VerbWrite, privA, false},
		{"human denied other private read", ownerA, VerbRead, privB, true},
		{"human denied other private write", ownerA, VerbWrite, privB, true},
		{"human reads other shared_ro", ownerA, VerbRead, sharedROB, false},
		{"human denied write other shared_ro", ownerA, VerbWrite, sharedROB, true},
		{"human reads other shared", ownerA, VerbRead, sharedB, false},
		{"human denied write other shared", ownerA, VerbWrite, sharedB, true},

		// Agent acting for owner A (owner-boundary rule: same owner allowed, different owner denied)
		{"agent reads same-owner private (self/child/sibling/other root)", agentOfA, VerbRead, privA, false},
		{"agent writes same-owner private (self/child/sibling/other root)", agentOfA, VerbWrite, privA, false},
		{"agent denied different-owner private read", agentOfA, VerbRead, privB, true},
		{"agent denied different-owner private write", agentOfA, VerbWrite, privB, true},
		{"agent reads different-owner shared_ro", agentOfA, VerbRead, sharedROB, false},
		{"agent denied write different-owner shared_ro", agentOfA, VerbWrite, sharedROB, true},
		{"agent reads different-owner shared", agentOfA, VerbRead, sharedB, false},
		{"agent denied write different-owner shared", agentOfA, VerbWrite, sharedB, true},

		// Agent B vs A
		{"agentB denied A private read", agentOfB, VerbRead, privA, true},
		{"agentB reads B private", agentOfB, VerbRead, privB, false},

		// Unresolved agent fails closed on private, can read shared
		{"unresolved agent denied private read", unresolvedAgent, VerbRead, privA, true},
		{"unresolved agent denied private write", unresolvedAgent, VerbWrite, privA, true},
		{"unresolved agent reads shared_ro", unresolvedAgent, VerbRead, sharedROB, false},

		// Zero principal & unowned object fail closed
		{"zero principal denied private", Principal{}, VerbRead, privA, true},
		{"human denied unowned private", ownerA, VerbRead, unowned, true},
		{"agent denied unowned private", agentOfA, VerbRead, unowned, true},

		// System principal acts for object's owner
		{"system reads any private", sys, VerbRead, privB, false},
		{"system writes any private", sys, VerbWrite, privB, false},
		{"system accesses unowned", sys, VerbWrite, unowned, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Can(tc.p, tc.verb, tc.obj)
			if tc.wantErr {
				if !errors.Is(err, ErrForbidden) {
					t.Fatalf("Can(%s, %s, %+v) = %v, want ErrForbidden", tc.p.String(), tc.verb, tc.obj, err)
				}
			} else if err != nil {
				t.Fatalf("Can(%s, %s, %+v) = %v, want nil", tc.p.String(), tc.verb, tc.obj, err)
			}
		})
	}
}

func TestPrincipalContextAndFormatting(t *testing.T) {
	p := Agent("agt_123", "local:uid=1000", "header_agent_token")
	if got := p.String(); got != "agent:agt_123" {
		t.Fatalf("Agent.String() = %q, want agent:agt_123", got)
	}
	if !p.IsAgent() || p.IsSystem() {
		t.Fatalf("unexpected flags on agent principal: %+v", p)
	}
	if got := p.EffectiveOwner(); got != "local:uid=1000" {
		t.Fatalf("EffectiveOwner = %q, want local:uid=1000", got)
	}

	ctx := WithPrincipal(context.Background(), p)
	got, ok := PrincipalFromContext(ctx)
	if !ok || got.String() != p.String() || got.EffectiveOwner() != p.EffectiveOwner() {
		t.Fatalf("PrincipalFromContext = (%+v, %v), want %+v", got, ok, p)
	}

	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatalf("expected PrincipalFromContext on empty ctx to return false")
	}
}
