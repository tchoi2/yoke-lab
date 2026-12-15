package web

import (
	"testing"
	"time"
)

func TestUIAuthStore_NilStoreInMemoryFallback(t *testing.T) {
	st := newUIAuthStore(nil)
	cur := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return cur }

	sess, err := st.CreateSession("local:uid=1000")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if sess.ID == "" || sess.CSRFToken == "" {
		t.Fatalf("expected non-empty session ID and CSRF token")
	}
	// Verify in-memory map stores only hashed keys (never plaintext session ID).
	if _, rawFound := st.sessions[sess.ID]; rawFound {
		t.Fatalf("in-memory session map must not be keyed by plaintext session ID")
	}

	got, ok := st.ValidateSession(sess.ID)
	if !ok || got.CSRFToken != sess.CSRFToken || got.OwnerPrincipal != "local:uid=1000" {
		t.Fatalf("ValidateSession failed: ok=%v got=%+v", ok, got)
	}

	// Revocation works cleanly.
	st.RevokeSession(sess.ID)
	if _, ok := st.ValidateSession(sess.ID); ok {
		t.Fatalf("expected revoked session to fail validation")
	}

	// Idle expiry works cleanly.
	sess2, err := st.CreateSession("local:uid=1000")
	if err != nil {
		t.Fatalf("CreateSession(2): %v", err)
	}
	cur = cur.Add(UISessionIdleTTL + time.Second)
	if _, ok := st.ValidateSession(sess2.ID); ok {
		t.Fatalf("expected idle-expired session to fail validation")
	}
}
