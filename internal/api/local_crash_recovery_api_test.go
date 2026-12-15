package api

import (
	"net/http"
	"testing"
	"time"
)

func TestAPI_WakeForceRecoverAndSkipSnapshotAuthz(t *testing.T) {
	f := newOwnershipTestFixture(t)
	fence, ok := f.orch.Leader().Fence()
	if !ok {
		t.Fatal("expected leader fence")
	}
	if err := f.ds.MarkLocalAgentCrashRecoveryStalledFenced(fence, "agt-A1", "stalled for test", "{}", time.Now().UTC()); err != nil {
		t.Fatalf("MarkLocalAgentCrashRecoveryStalledFenced: %v", err)
	}

	// 1. skip_snapshot without force_recover -> 400 Bad Request.
	status, raw := f.doReq(t, http.MethodPost, "/v1/agents/agt-A1/wake", "", `{"skip_snapshot":true}`)
	if status != http.StatusBadRequest {
		t.Fatalf("skip_snapshot without force_recover: status=%d want 400 body=%s", status, string(raw))
	}

	// 2. Agent principal (agent:agt-A) MUST be rejected with 403 Forbidden for both force_recover and skip_snapshot!
	status, raw = f.doReq(t, http.MethodPost, "/v1/agents/agt-A1/wake", f.tokA, `{"force_recover":true}`)
	if status != http.StatusForbidden {
		t.Fatalf("agent:* force_recover: status=%d want 403 body=%s", status, string(raw))
	}
	status, raw = f.doReq(t, http.MethodPost, "/v1/agents/agt-A1/wake", f.tokA, `{"force_recover":true,"skip_snapshot":true}`)
	if status != http.StatusForbidden {
		t.Fatalf("agent:* force_recover+skip_snapshot: status=%d want 403 body=%s", status, string(raw))
	}

	// 3. Human principal calling force_recover + skip_snapshot -> 202 Accepted!
	status, raw = f.doReq(t, http.MethodPost, "/v1/agents/agt-A1/wake", "", `{"force_recover":true,"skip_snapshot":true}`)
	if status != http.StatusAccepted {
		t.Fatalf("human force_recover+skip_snapshot: status=%d want 202 body=%s", status, string(raw))
	}
}
