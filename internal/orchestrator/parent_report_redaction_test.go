package orchestrator

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/store"
)

func TestParentReportOutboxScrubsSecretsBeforeParentDelivery(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	now := time.Now().UTC()
	wd := t.TempDir()
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "parent-1", Name: "Parent", Kind: "lead", Harness: "tawl-native",
		Origin: store.AgentOriginManaged, State: store.AgentStateIdleWarm,
	}, "", wd, now); err != nil {
		t.Fatalf("UpsertManagedAgent(parent-1): %v", err)
	}
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "child-1", Name: "Child", Kind: "worker", Harness: "tawl-native",
		Origin: store.AgentOriginManaged, State: store.AgentStateActive,
	}, "parent-1", wd, now); err != nil {
		t.Fatalf("UpsertManagedAgent(child-1): %v", err)
	}

	orch := &Orchestrator{
		cfg: Config{
			Store:          ds,
			ReportCapBytes: 16 * 1024,
			Now:            func() time.Time { return time.Now().UTC() },
		},
		notifyCh: make(chan struct{}, 1),
	}

	const leakedSecret = "sk-ant-childLeakedSecret987654"
	rawReport := "finished task; leaked token " + leakedSecret + " and GITHUB_TOKEN=ghp_1234567890abcdef"
	items := orch.buildTurnOutbox(
		store.Agent{ID: "child-1", Name: "Child"},
		"tsk_child_1",
		"ses_child_1",
		"completed",
		rawReport,
		true,
	)

	var parentItem *store.OutboxItem
	for i := range items {
		if strings.Contains(items[i].PayloadJSON, leakedSecret) || strings.Contains(items[i].PayloadJSON, "ghp_1234567890abcdef") {
			t.Fatalf("outbox item %s leaked raw secret: %s", items[i].Kind, items[i].PayloadJSON)
		}
		if items[i].Kind == "parent_report" {
			parentItem = &items[i]
		}
	}
	if parentItem == nil {
		t.Fatalf("expected parent_report outbox item, got %+v", items)
	}
	var parsed ParentReportPayload
	if err := json.Unmarshal([]byte(parentItem.PayloadJSON), &parsed); err != nil {
		t.Fatalf("unmarshal ParentReportPayload: %v", err)
	}
	if !strings.Contains(parsed.Report, "[redacted]") {
		t.Fatalf("expected [redacted] in ParentReportPayload.Report, got %q", parsed.Report)
	}

	// Also verify defaultOutboxDispatcher scrubs defensively even if an unredacted legacy row is dispatched!
	legacyPayload, _ := json.Marshal(ParentReportPayload{
		ParentID: "parent-1",
		AgentID:  "child-1",
		TaskID:   "tsk_legacy_1",
		Outcome:  "completed",
		Report:   "legacy leak " + leakedSecret,
	})
	disp := &defaultOutboxDispatcher{orch: orch}
	if err := disp.Dispatch(context.Background(), store.OutboxItem{
		Kind:        "parent_report",
		DedupeKey:   "report:child-1:tsk_legacy_1",
		PayloadJSON: string(legacyPayload),
	}); err != nil {
		t.Fatalf("Dispatch legacy parent_report: %v", err)
	}

	inboxItems, err := ds.ListAgentInbox("parent-1", "queued", 10)
	if err != nil {
		t.Fatalf("ListAgentInbox(parent-1): %v", err)
	}
	if len(inboxItems) != 1 {
		t.Fatalf("expected 1 parent inbox item, got %d", len(inboxItems))
	}
	if strings.Contains(inboxItems[0].Body, leakedSecret) || !strings.Contains(inboxItems[0].Body, "[redacted]") {
		t.Fatalf("parent inbox item was not scrubbed: %q", inboxItems[0].Body)
	}
}
