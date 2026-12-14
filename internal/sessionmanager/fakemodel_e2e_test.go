package sessionmanager

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/testutil/fakemodel"
)

func TestFakeModelWorkerFoundingTaskAndParentReport(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_CONFIG", filepath.Join(tmp, "config.toml"))

	fm, err := fakemodel.Start("127.0.0.1:0", "demo", "Release notes drafted.")
	if err != nil {
		t.Fatalf("fakemodel.Start: %v", err)
	}
	defer fm.Close()

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.LocalBase = fm.URL()
	cfg.LocalAPIKey = "demo-key"
	cfg.Model = "local/demo"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	rtr := provider.NewRouter(cfg)
	mgr, err := New(cfg, ds, rtr)
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	workDir := filepath.Join(tmp, "work")
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    "lead",
		Title: "Lead",
		Kind:  store.KindStandard,
		Model: "local/demo",
		Cwd:   workDir,
	}, false); err != nil {
		t.Fatalf("CreateSession(lead): %v", err)
	}

	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:              "worker-2",
		Title:           "Worker two",
		Kind:            store.KindWorker,
		ParentSessionID: "lead",
		Model:           "local/demo",
		Cwd:             workDir,
		InitialPrompt:   "Write the release notes",
	}, false); err != nil {
		t.Fatalf("CreateSession(worker-2): %v", err)
	}

	// Wait for worker-2's founding task to complete with the canned report.
	deadline := time.Now().Add(10 * time.Second)
	var completedTask *store.Task
	for time.Now().Before(deadline) {
		tasks, _ := mgr.ListTasks(store.TaskFilter{AgentID: "worker-2"})
		if len(tasks) == 1 && tasks[0].Status == store.TaskStatusCompleted {
			tc := tasks[0]
			completedTask = &tc
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if completedTask == nil {
		tasks, _ := mgr.ListTasks(store.TaskFilter{AgentID: "worker-2"})
		t.Fatalf("worker-2 founding task did not complete: %+v", tasks)
	}
	if !strings.Contains(completedTask.Report, "Release notes drafted.") {
		t.Fatalf("worker-2 task report=%q, want substring %q", completedTask.Report, "Release notes drafted.")
	}

	// Wait for the worker completion report to be delivered into lead's session messages.
	delivered := false
	for time.Now().Before(deadline) {
		_, msgs, err := mgr.InspectSession("lead", 20)
		if err == nil {
			for _, m := range msgs {
				for _, p := range m.Parts {
					if strings.Contains(p.Text, "[WORKER COMPLETED: worker-2") && strings.Contains(p.Text, "Release notes drafted.") {
						delivered = true
						break
					}
				}
			}
		}
		if delivered {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !delivered {
		_, msgs, _ := mgr.InspectSession("lead", 20)
		t.Fatalf("expected worker-2 completion report in lead messages, got %+v", msgs)
	}
}
