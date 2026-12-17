package orchestrator

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
)

func TestSanitizeUntrustedStripsControlCharacters(t *testing.T) {
	in := "ok\x1b[31mred\x1b[0m\r\nline2\x00\x07\ttab\xff end"
	got := sanitizeUntrusted(in, 1024)
	for _, r := range got {
		if r < 0x20 || r == 0x7f {
			t.Fatalf("control character %q survived in %q", r, got)
		}
	}
	if !strings.Contains(got, "ok") || !strings.Contains(got, "line2") || !strings.Contains(got, "end") {
		t.Fatalf("printable text lost: %q", got)
	}
	if long := sanitizeUntrusted(strings.Repeat("a", 5000), 100); len(long) > 103 {
		t.Fatalf("tail not bounded: %d", len(long))
	}
}

type rootPolicySink struct{ events []adapter.Event }

func (s *rootPolicySink) EmitEvent(ev adapter.Event)      { s.events = append(s.events, ev) }
func (s *rootPolicySink) EmitUsage(_ adapter.UsageRecord) {}

func TestEnforceRemoteRootPolicy(t *testing.T) {
	ip := func(v int) *int { return &v }
	for _, tc := range []struct {
		name      string
		policy    string
		uid       *int
		wantErr   bool
		wantEvent bool
	}{
		{"require_root", spec.RootPolicyRequireNonRoot, ip(0), true, false},
		{"require_unknown_fails_closed", spec.RootPolicyRequireNonRoot, nil, true, false},
		{"require_negative_fails_closed", spec.RootPolicyRequireNonRoot, ip(-1), true, false},
		{"require_nonroot", spec.RootPolicyRequireNonRoot, ip(1000), false, false},
		{"warn_root_warns_with_event", spec.RootPolicyWarn, ip(0), false, true},
		{"warn_unknown_accepted", spec.RootPolicyWarn, nil, false, false},
		{"warn_nonroot_quiet", spec.RootPolicyWarn, ip(1000), false, false},
		{"allow_root_root", spec.RootPolicyAllowRoot, ip(0), false, false},
		{"allow_root_unknown", spec.RootPolicyAllowRoot, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &rootPolicySink{}
			o := &Orchestrator{cfg: Config{EventSink: sink, Now: func() time.Time { return time.Unix(0, 0) }}}
			err := o.enforceRemoteRootPolicy(store.Agent{ID: "a1"}, "drv", "sb1", tc.uid, tc.policy)
			if tc.wantErr != (err != nil) {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, ErrRemoteRootPolicyViolation) {
				t.Fatalf("error must wrap ErrRemoteRootPolicyViolation: %v", err)
			}
			if got := len(sink.events) > 0 && sink.events[0].Type == EventTypeRemoteRootSandboxWarning; got != tc.wantEvent {
				t.Fatalf("warning event = %v, want %v", got, tc.wantEvent)
			}
		})
	}
}

func TestRootPolicyViolationFailsFastAsBadSpec(t *testing.T) {
	err := fmt.Errorf("create: %w", fmt.Errorf("%w: sandbox runs as root", ErrRemoteRootPolicyViolation))
	cause, permanent := classifyPreTurnError(err)
	if cause != LaunchCauseBadSpec || !permanent {
		t.Fatalf("classify = (%q, %v), want (%q, true)", cause, permanent, LaunchCauseBadSpec)
	}
}
