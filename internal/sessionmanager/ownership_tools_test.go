package sessionmanager

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/authz"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
)

type ownershipNoopProv struct{}

func (ownershipNoopProv) ContextWindow(string) int { return 1_048_576 }
func (ownershipNoopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func TestSessionControllerOwnerScopingAndSecretRedaction(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	mgr, err := New(cfg, ds, ownershipNoopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	ownerA := authz.DaemonOwner()
	ownerOther := "local:uid=999999"

	// Create same-owner sessions: root A, child A1, sibling root B.
	if _, err := mgr.CreateSession(CreateSessionReq{ID: "ses-A", Title: "Root A", Cwd: tmp, OwnerPrincipal: ownerA}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateSession(CreateSessionReq{ID: "ses-A1", Title: "Child A1", ParentSessionID: "ses-A", Cwd: tmp}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateSession(CreateSessionReq{ID: "ses-B", Title: "Root B", Cwd: tmp, OwnerPrincipal: ownerA}, false); err != nil {
		t.Fatal(err)
	}

	// Create other-owner private session and other-owner shared_ro session.
	if _, err := mgr.CreateSession(CreateSessionReq{ID: "ses-other-priv", Title: "Other Private", Cwd: tmp, OwnerPrincipal: ownerOther, Visibility: "private"}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateSession(CreateSessionReq{ID: "ses-other-ro", Title: "Other SharedRO", Cwd: tmp, OwnerPrincipal: ownerOther, Visibility: "shared_ro"}, false); err != nil {
		t.Fatal(err)
	}

	// Verify child inherited ownerA unconditionally.
	if idxA1, err := ds.GetSessionIndex("ses-A1"); err != nil || idxA1.OwnerPrincipal != ownerA {
		t.Fatalf("child ses-A1 owner = %q (err=%v), want %q", idxA1.OwnerPrincipal, err, ownerA)
	}

	// 1. ListSessionsSummary from ses-A sees A, A1, B, and other-ro, but NEVER other-priv.
	listOut, err := mgr.ListSessionsSummary(ctx, "ses-A", false)
	if err != nil {
		t.Fatalf("ListSessionsSummary: %v", err)
	}
	for _, want := range []string{"ses-A", "ses-A1", "ses-B", "ses-other-ro"} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("ListSessionsSummary missing %q:\n%s", want, listOut)
		}
	}
	if strings.Contains(listOut, "ses-other-priv") {
		t.Fatalf("ListSessionsSummary leaked other-owner private session:\n%s", listOut)
	}

	// 2. InspectSessionSummary / SendToSession / CancelSessionRun / ArchiveTargetSession:
	//    - Allowed for same-owner child A1 and root B.
	if _, err := mgr.InspectSessionSummary(ctx, "ses-A", "ses-A1", 5); err != nil {
		t.Fatalf("InspectSessionSummary(same-owner child) failed: %v", err)
	}
	if _, err := mgr.InspectSessionSummary(ctx, "ses-A", "ses-B", 5); err != nil {
		t.Fatalf("InspectSessionSummary(same-owner sibling root) failed: %v", err)
	}

	//    - Denied (authz.ErrForbidden) for other-owner private session across all tools.
	if _, err := mgr.InspectSessionSummary(ctx, "ses-A", "ses-other-priv", 5); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("InspectSessionSummary(other-priv) err = %v, want authz.ErrForbidden", err)
	}
	if err := mgr.SendToSession(ctx, "ses-A", "ses-other-priv", "hi", store.DeliveryFollowUp); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("SendToSession(other-priv) err = %v, want authz.ErrForbidden", err)
	}
	if err := mgr.CancelSessionRun(ctx, "ses-A", "ses-other-priv"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("CancelSessionRun(other-priv) err = %v, want authz.ErrForbidden", err)
	}
	if err := mgr.ArchiveTargetSession(ctx, "ses-A", "ses-other-priv"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("ArchiveTargetSession(other-priv) err = %v, want authz.ErrForbidden", err)
	}

	//    - Other-owner shared_ro: read allowed, write denied.
	if _, err := mgr.InspectSessionSummary(ctx, "ses-A", "ses-other-ro", 5); err != nil {
		t.Fatalf("InspectSessionSummary(other-ro) failed: %v", err)
	}
	if err := mgr.SendToSession(ctx, "ses-A", "ses-other-ro", "hi", store.DeliveryFollowUp); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("SendToSession(other-ro) err = %v, want authz.ErrForbidden", err)
	}
	if err := mgr.CancelSessionRun(ctx, "ses-A", "ses-other-ro"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("CancelSessionRun(other-ro) err = %v, want authz.ErrForbidden", err)
	}
	if err := mgr.ArchiveTargetSession(ctx, "ses-A", "ses-other-ro"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("ArchiveTargetSession(other-ro) err = %v, want authz.ErrForbidden", err)
	}

	// 3. Secret redaction in InspectSessionSummary.
	ssB, err := store.OpenSessionStore(cfg.SessionDBPath("ses-B"))
	if err != nil {
		t.Fatal(err)
	}
	defer ssB.Close()
	if _, err := ssB.AppendMessage("root", "run-redact-1", 0, 1, "user", []store.MessagePart{
		{Text: "Use sk-ant-api03-SUPERSECRETUSER1234567890"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ssB.AppendMessage("root", "run-redact-1", 1, 1, "assistant", []store.MessagePart{
		{
			FunctionCall: &store.FunctionCall{
				ID:   "tc-1",
				Name: "bash",
				Args: json.RawMessage(`{"api_key":"sk-ant-api03-SUPERSECRETKEY9999999999","password":"hunter2_secret","command":"echo ok"}`),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ssB.AppendMessage("root", "run-redact-1", 2, 1, "tool", []store.MessagePart{
		{
			FunctionResponse: &store.FunctionResponse{
				ID:   "tc-1",
				Name: "bash",
				Response: map[string]any{
					"output": "Authorization: Bearer tok_supersecret_9876543210\nsk-proj-ABCDE12345678901234567890\nnormal line",
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	summary, err := mgr.InspectSessionSummary(ctx, "ses-A", "ses-B", 10)
	if err != nil {
		t.Fatalf("InspectSessionSummary(ses-B): %v", err)
	}
	for _, secret := range []string{
		"SUPERSECRETUSER1234567890",
		"SUPERSECRETKEY9999999999",
		"hunter2_secret",
		"tok_supersecret_9876543210",
		"sk-proj-ABCDE12345678901234567890",
	} {
		if strings.Contains(summary, secret) {
			t.Fatalf("InspectSessionSummary leaked secret %q:\n%s", secret, summary)
		}
	}
	if !strings.Contains(summary, "[redacted]") {
		t.Fatalf("InspectSessionSummary expected [redacted] markers:\n%s", summary)
	}
	if !strings.Contains(summary, "normal line") {
		t.Fatalf("InspectSessionSummary dropped non-secret content:\n%s", summary)
	}
}
