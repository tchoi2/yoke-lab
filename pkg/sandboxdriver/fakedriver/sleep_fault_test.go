package fakedriver_test

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

// faultHarness runs one fault scenario against a fresh fake with both injection
// paths available.
type faultHarness struct {
	t       *testing.T
	cfg     fakedriver.Config
	drv     *fakedriver.Driver
	cli     *sandboxdriver.Client
	viaFile bool
	crashed atomic.Int32
}

func (h *faultHarness) inject(id string, f fakedriver.SleepFault) {
	h.t.Helper()
	if h.viaFile {
		writeFaultFile(h.t, h.cfg.SleepFaultDir, id, f)
		return
	}
	if err := h.drv.InjectSleepFault(id, f); err != nil {
		h.t.Fatalf("InjectSleepFault: %v", err)
	}
}

func (h *faultHarness) suspend(id, tier string) sandboxdriver.SuspendSandboxResp {
	h.t.Helper()
	r, err := h.cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier})
	if err != nil {
		h.t.Fatalf("suspend: %v", err)
	}
	return r
}

func (h *faultHarness) writeNote(id, text string) {
	h.t.Helper()
	drvExec(h.t, h.drv, id, "sh", "-c", "echo "+text+" > note.txt")
}

func (h *faultHarness) note(id string) string {
	h.t.Helper()
	return drvExec(h.t, h.drv, id, "cat", "note.txt")
}

func (h *faultHarness) status(id string) sandboxdriver.StatusSandboxResp {
	h.t.Helper()
	st, err := h.cli.SandboxStatus(bg, id)
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

func wantStateErr(t *testing.T, err error, kind error) sandboxdriver.StateErrorData {
	t.Helper()
	if !errors.Is(err, kind) {
		t.Fatalf("want %v, got %v", kind, err)
	}
	data, ok := sandboxdriver.DecodeStateErrorData(err)
	if !ok {
		t.Fatalf("%v carries no decodable state error data", err)
	}
	return data
}

func TestFakeSleepFaultTable(t *testing.T) {
	rows := []struct {
		name string
		run  func(h *faultHarness)
	}{
		{"state_lost", func(h *faultHarness) {
			h.writeNote("sb", "precious")
			s := h.suspend("sb", "cold")
			h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateLost})
			_, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
			data := wantStateErr(t, err, sandboxdriver.ErrStateLost)
			if data.Tier != "cold" || data.FilesystemGenerationID == "" || data.Detail == "" {
				t.Fatalf("STATE_LOST data not populated: %+v", data)
			}
			if fileExists(journalFile(h.cfg.RootDir, "sb")) {
				t.Fatal("journal survived state_lost")
			}
			// The state stays lost: no empty sandbox appears later.
			_, err = h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"})
			wantStateErr(t, err, sandboxdriver.ErrStateLost)
			if st := h.status("sb"); st.State != sandboxdriver.StateSuspended {
				t.Fatalf("lost sandbox status %+v", st)
			}
		}},
		{"state_corrupt", func(h *faultHarness) {
			h.writeNote("sb", "keepme")
			s := h.suspend("sb", "cold")
			h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateCorrupt})
			for i := 0; i < 2; i++ { // never resumed, not even on a retry
				_, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
				data := wantStateErr(t, err, sandboxdriver.ErrStateCorrupt)
				if data.Tier != "cold" || data.FilesystemGenerationID != s.FilesystemGenerationID {
					t.Fatalf("STATE_CORRUPT data: %+v", data)
				}
			}
			if !fileExists(journalFile(h.cfg.RootDir, "sb")) {
				t.Fatal("artefacts (journal) must be kept for state_corrupt")
			}
			if b, err := os.ReadFile(filepath.Join(h.cfg.RootDir, "sb", "workspace", "note.txt")); err != nil || strings.TrimSpace(string(b)) != "keepme" {
				t.Fatalf("workspace artefact changed: %q %v", b, err)
			}
			if st := h.status("sb"); st.State != sandboxdriver.StateSuspended {
				t.Fatalf("corrupt sandbox status %+v", st)
			}
		}},
		{"state_unclean", func(h *faultHarness) {
			h.writeNote("sb", "dirty")
			s := h.suspend("sb", "cold")
			before, _ := os.ReadFile(filepath.Join(h.cfg.RootDir, "sb", "workspace", "note.txt"))
			h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateUnclean})
			// Without the opt-in: STATE_UNCLEAN and not a byte changes.
			_, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
			data := wantStateErr(t, err, sandboxdriver.ErrStateUnclean)
			if data.FilesystemGenerationID != s.FilesystemGenerationID {
				t.Fatalf("STATE_UNCLEAN data: %+v", data)
			}
			after, _ := os.ReadFile(filepath.Join(h.cfg.RootDir, "sb", "workspace", "note.txt"))
			if !strings.EqualFold(string(before), string(after)) {
				t.Fatal("unauthorized resume changed workspace bytes")
			}
			if st := h.status("sb"); st.State != sandboxdriver.StateSuspended || st.FilesystemGenerationID != s.FilesystemGenerationID {
				t.Fatalf("status after refused repair: %+v", st)
			}
			// With the opt-in: repaired, cold, new generation.
			rr, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID, AllowFSCKRecovery: true})
			if err != nil {
				t.Fatal(err)
			}
			if !rr.RecoveredFromUncleanShutdown || rr.ResumedFromTier != "cold" || rr.FilesystemGenerationID == "" || rr.FilesystemGenerationID == s.FilesystemGenerationID {
				t.Fatalf("repaired resume: %+v", rr)
			}
			if got := h.note("sb"); got != "dirty" {
				t.Fatalf("note after repair = %q", got)
			}
			// The repair re-seals: the next cycle is clean.
			s2 := h.suspend("sb", "cold")
			rr2, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s2.FilesystemGenerationID})
			if err != nil || rr2.RecoveredFromUncleanShutdown {
				t.Fatalf("post-repair resume: %+v %v", rr2, err)
			}
		}},
		{"state_unclean_repair_fails", func(h *faultHarness) {
			s := h.suspend("sb", "cold")
			h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateUncleanRepairBad})
			_, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
			wantStateErr(t, err, sandboxdriver.ErrStateUnclean)
			_, err = h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID, AllowFSCKRecovery: true})
			wantStateErr(t, err, sandboxdriver.ErrStateCorrupt)
			if st := h.status("sb"); st.State != sandboxdriver.StateSuspended {
				t.Fatalf("status after failed repair: %+v", st)
			}
		}},
		{"state_unclean_at_suspend", func(h *faultHarness) {
			// Injected while running: the next suspend seals the journal unclean.
			h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateUnclean})
			s := h.suspend("sb", "hot")
			_, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
			wantStateErr(t, err, sandboxdriver.ErrStateUnclean)
			rr, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID, AllowFSCKRecovery: true})
			if err != nil || !rr.RecoveredFromUncleanShutdown || rr.ResumedFromTier != "cold" {
				t.Fatalf("repair of a hot suspend: %+v %v", rr, err)
			}
		}},
		{"stale_generation_suspend", func(h *faultHarness) {
			first := h.suspend("sb", "cold")
			if _, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"}); err != nil {
				t.Fatal(err)
			}
			h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStaleGeneration})
			second := h.suspend("sb", "cold")
			if second.FilesystemGenerationID != first.FilesystemGenerationID {
				t.Fatalf("stale suspend answered %q, want the older %q", second.FilesystemGenerationID, first.FilesystemGenerationID)
			}
			if st := h.status("sb"); st.FilesystemGenerationID == first.FilesystemGenerationID {
				t.Fatalf("real journal generation should differ from the stale answer: %+v", st)
			}
			// One-shot: the next cycle answers a fresh generation.
			if _, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"}); err != nil {
				t.Fatal(err)
			}
			third := h.suspend("sb", "cold")
			if third.FilesystemGenerationID == first.FilesystemGenerationID || third.FilesystemGenerationID == "" {
				t.Fatalf("fault was not one-shot: %+v", third)
			}
		}},
		{"stale_generation_resume", func(h *faultHarness) {
			s := h.suspend("sb", "cold")
			h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStaleGeneration})
			rr, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
			if err != nil {
				t.Fatal(err)
			}
			if rr.FilesystemGenerationID == s.FilesystemGenerationID || rr.FilesystemGenerationID == "" {
				t.Fatalf("stale resume answered %q, want an older generation than %q", rr.FilesystemGenerationID, s.FilesystemGenerationID)
			}
		}},
		{"crash_mid_suspend", func(h *faultHarness) {
			s := h.suspend("sb", "cold")
			if _, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"}); err != nil {
				t.Fatal(err)
			}
			h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultCrashMidSuspend})
			if _, err := h.cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"}); err == nil {
				t.Fatal("suspend should fail when the driver crashes mid suspend")
			}
			if h.crashed.Load() != 1 {
				t.Fatalf("CrashFunc calls = %d, want 1", h.crashed.Load())
			}
			// No generation was minted and no temp journal is left; sandbox is running.
			if st := h.status("sb"); st.State != sandboxdriver.StateRunning {
				t.Fatalf("status after crashed suspend: %+v", st)
			}
			if fileExists(journalFile(h.cfg.RootDir, "sb") + ".tmp") {
				t.Fatal("temp journal left behind")
			}
			b, err := os.ReadFile(journalFile(h.cfg.RootDir, "sb"))
			if err != nil || !strings.Contains(string(b), s.FilesystemGenerationID) {
				t.Fatalf("committed journal must still be the previous generation: %s %v", b, err)
			}
			// One-shot: the next suspend works.
			if again := h.suspend("sb", "cold"); again.FilesystemGenerationID == s.FilesystemGenerationID {
				t.Fatal("generation reused after crashed suspend")
			}
		}},
	}
	for _, row := range rows {
		for _, viaFile := range []bool{false, true} {
			name := row.name + "/inproc"
			if viaFile {
				name = row.name + "/file"
			}
			t.Run(name, func(t *testing.T) {
				h := &faultHarness{t: t, viaFile: viaFile}
				h.cfg = sleepCfg(t, "hot", "cold")
				h.cfg.SleepFSCKRecovery = true
				h.cfg.SleepFaultDir = t.TempDir()
				h.cfg.CrashFunc = func() { h.crashed.Add(1) }
				h.cli, h.drv = startInProcessFakeClient(t, h.cfg)
				if _, err := h.cli.Handshake(bg); err != nil {
					t.Fatal(err)
				}
				createSB(t, h.drv, "sb")
				row.run(h)
				if viaFile {
					if left, _ := filepath.Glob(filepath.Join(h.cfg.SleepFaultDir, "*.json")); len(left) != 0 {
						t.Fatalf("fault file not deleted after use: %v", left)
					}
				}
			})
		}
	}
}

func TestFakeSleepFaultValidation(t *testing.T) {
	drv := newSleepDriver(t, sleepCfg(t, "hot", "cold"))
	createSB(t, drv, "sb")
	for _, f := range []fakedriver.SleepFault{
		{Kind: "bogus"},
		{Kind: fakedriver.SleepFaultDemote},
		{Kind: fakedriver.SleepFaultDemote, ToTier: "lukewarm"},
		{Kind: fakedriver.SleepFaultDemote, ToTier: "cold", Reason: "boredom"},
		{Kind: fakedriver.SleepFaultDemote, ToTier: "cold", Duration: -1},
	} {
		if err := drv.InjectSleepFault("sb", f); err == nil {
			t.Fatalf("fault %+v accepted", f)
		}
	}
	if err := drv.InjectSleepFault("nope", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateLost}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		t.Fatalf("unknown sandbox: %v", err)
	}
}

func TestFakeSleepMalformedFaultFileIgnored(t *testing.T) {
	cfg := sleepCfg(t, "cold")
	cfg.SleepFaultDir = t.TempDir()
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb")
	p := filepath.Join(cfg.SleepFaultDir, "sb.json")
	if err := os.WriteFile(p, []byte(`{"kind":"state_lost"`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	if fileExists(p) {
		t.Fatal("malformed fault file not deleted")
	}
	if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID}); err != nil {
		t.Fatalf("resume after malformed fault: %v", err)
	}
}

func TestFakeSleepGenerationMismatchIsStateLost(t *testing.T) {
	drv := newSleepDriver(t, sleepCfg(t, "hot", "cold"))
	createSB(t, drv, "sb")
	s, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: "g99-deadbeef"})
	data := wantStateErr(t, err, sandboxdriver.ErrStateLost)
	if data.Tier != "cold" || data.FilesystemGenerationID != s.FilesystemGenerationID {
		t.Fatalf("mismatch data: %+v", data)
	}
	if rpc := sandboxdriver.ErrorToRPC(err); rpc.Code != sandboxdriver.ErrCodeStateLost {
		t.Fatalf("wire code %d", rpc.Code)
	}
	// An unknown sandbox on a tiered driver is lost state, not "not found".
	_, err = drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "never-existed"})
	wantStateErr(t, err, sandboxdriver.ErrStateLost)
	// The matching generation still resumes.
	if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID}); err != nil {
		t.Fatal(err)
	}
}

func TestFakeSleepLatency(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepResumeLatency = map[string]time.Duration{"hot": 120 * time.Millisecond}
	cfg.SleepSuspendLatency = map[string]time.Duration{"cold": 120 * time.Millisecond}
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb")
	start := time.Now()
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) >= 100*time.Millisecond {
		t.Fatal("hot suspend should not pay the cold suspend latency")
	}
	start = time.Now()
	if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 120*time.Millisecond {
		t.Fatalf("hot resume took %v, want >= 120ms", d)
	}
	start = time.Now()
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 120*time.Millisecond {
		t.Fatalf("cold suspend took %v, want >= 120ms", d)
	}
	// A cancelled context aborts the simulated wait.
	cctx, cancel := contextWithTimeout(20 * time.Millisecond)
	defer cancel()
	cfg2 := sleepCfg(t, "cold")
	cfg2.SleepResumeLatency = map[string]time.Duration{"cold": time.Minute}
	drv2 := newSleepDriver(t, cfg2)
	createSB(t, drv2, "sb2")
	if _, err := drv2.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb2", Tier: "cold"}); err != nil {
		t.Fatal(err)
	}
	if _, err := drv2.ResumeSandbox(cctx, sandboxdriver.ResumeSandboxReq{SandboxID: "sb2"}); err == nil {
		t.Fatal("resume ignored its context during simulated latency")
	}
}

func TestFakeSleepDemotionNotification(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepMemoryBytes = 2 << 20
	cfg.SleepPlacementKeys = 1
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	states := collectStates(cli)
	if _, err := cli.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{SandboxID: "sb", MinIsolation: "I3"}); err != nil {
		t.Fatal(err)
	}
	drvExec(t, drv, "sb", "sh", "-c", "echo data > f.txt")
	s, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
	if err != nil {
		t.Fatal(err)
	}
	// The suspend itself is announced without tier fields (a suspend is not a demotion).
	for _, n := range states.snapshot() {
		if n.State == sandboxdriver.StateSuspended && (n.SleepTier != "" || n.FilesystemGenerationID != "" || n.DemotionState != "") {
			t.Fatalf("plain suspend notification carries sleep fields: %+v", n)
		}
	}

	if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultDemote, ToTier: "cold", Reason: "memory_pressure", Duration: 300 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	// In progress: tier and generation unchanged, status shows the demotion.
	inprog := states.waitFor(t, "in_progress", func(n sandboxdriver.SandboxStateNotif) bool {
		return n.DemotionState == sandboxdriver.DemotionStateInProgress
	})
	if inprog.SleepTier != "hot" || inprog.FilesystemGenerationID != s.FilesystemGenerationID || inprog.DemotionTargetTier != "cold" ||
		inprog.Reason != "memory_pressure" || inprog.DemotionStartedAt.IsZero() || inprog.HeldMemoryBytes != 2<<20 || inprog.PlacementKey == "" ||
		inprog.State != sandboxdriver.StateSuspended {
		t.Fatalf("in_progress notification: %+v", inprog)
	}
	st, err := cli.SandboxStatus(bg, "sb")
	if err != nil {
		t.Fatal(err)
	}
	if st.DemotionState != sandboxdriver.DemotionStateInProgress || st.DemotionTargetTier != "cold" || st.SleepTier != "hot" || st.FilesystemGenerationID != s.FilesystemGenerationID {
		t.Fatalf("status during demotion: %+v", st)
	}
	list, _ := cli.ListSandboxes(bg, sandboxdriver.ListSandboxesReq{})
	if len(list.Sandboxes) != 1 || list.Sandboxes[0].DemotionState != sandboxdriver.DemotionStateInProgress {
		t.Fatalf("list during demotion: %+v", list.Sandboxes)
	}
	for _, n := range states.snapshot() {
		if n.DemotionState == sandboxdriver.DemotionStateCommitted {
			t.Fatal("committed announced before the simulated data movement finished")
		}
	}

	// A resume during the window waits for the commit; the caller's expected
	// generation predates it, so the answer is STATE_LOST naming the new generation.
	rr, err := cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
	if err == nil {
		t.Fatalf("resume expecting the pre-demotion generation should be STATE_LOST after the demotion minted a new one, got %+v", rr)
	}
	data := wantStateErr(t, err, sandboxdriver.ErrStateLost)
	committed := states.waitFor(t, "committed", func(n sandboxdriver.SandboxStateNotif) bool {
		return n.DemotionState == sandboxdriver.DemotionStateCommitted
	})
	if committed.SleepTier != "cold" || committed.DemotionTargetTier != "cold" || committed.FilesystemGenerationID == "" ||
		committed.FilesystemGenerationID == s.FilesystemGenerationID || committed.Reason != "memory_pressure" ||
		committed.HeldMemoryBytes != 0 || committed.HeldDiskBytes <= 0 || committed.PlacementKey == "" || !committed.DemotionStartedAt.Equal(inprog.DemotionStartedAt) {
		t.Fatalf("committed notification: %+v", committed)
	}
	if data.Tier != "cold" || data.FilesystemGenerationID != committed.FilesystemGenerationID {
		t.Fatalf("STATE_LOST data after demotion: %+v", data)
	}
	// Now the new generation resumes from cold.
	rr, err = cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: committed.FilesystemGenerationID})
	if err != nil {
		t.Fatal(err)
	}
	if rr.ResumedFromTier != "cold" || rr.FilesystemGenerationID != committed.FilesystemGenerationID {
		t.Fatalf("resume after demotion: %+v", rr)
	}
	if got := drvExec(t, drv, "sb", "cat", "f.txt"); got != "data" {
		t.Fatalf("file after demotion = %q", got)
	}
}

func TestFakeSleepDemotionResumeWaitsForCommit(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb")
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}); err != nil {
		t.Fatal(err)
	}
	if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultDemote, ToTier: "cold", Duration: 200 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	rr, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"}) // no expected generation
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("resume returned after %v, before the demotion committed", d)
	}
	if rr.ResumedFromTier != "cold" || rr.FilesystemGenerationID == "" {
		t.Fatalf("resume across demotion: %+v", rr)
	}
}

func TestFakeSleepDemotionResumePolicyLost(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepDemoteResumePolicy = fakedriver.SleepDemoteResumeLost
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb")
	s, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
	if err != nil {
		t.Fatal(err)
	}
	if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultDemote, ToTier: "cold", Duration: 200 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	_, err = drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
	data := wantStateErr(t, err, sandboxdriver.ErrStateLost)
	if data.Tier != "hot" || data.FilesystemGenerationID != s.FilesystemGenerationID {
		t.Fatalf("lost-policy data: %+v", data)
	}
}

func TestFakeSleepDemotionArmedAtSuspendViaFile(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepFaultDir = t.TempDir()
	cli, _ := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	states := collectStates(cli)
	if _, err := cli.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{SandboxID: "sb", MinIsolation: "I3"}); err != nil {
		t.Fatal(err)
	}
	writeFaultFile(t, cfg.SleepFaultDir, "sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultDemote, ToTier: "cold", Reason: "node_drain"})
	s, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Tier != "hot" {
		t.Fatalf("suspend answer: %+v", s)
	}
	committed := states.waitFor(t, "committed", func(n sandboxdriver.SandboxStateNotif) bool {
		return n.DemotionState == sandboxdriver.DemotionStateCommitted
	})
	if committed.Reason != "node_drain" || committed.SleepTier != "cold" || committed.FilesystemGenerationID == s.FilesystemGenerationID {
		t.Fatalf("committed: %+v", committed)
	}
	// Ordering on the wire: the suspend announcement precedes both demotion events.
	var order []string
	for _, n := range states.snapshot() {
		switch {
		case n.DemotionState != "":
			order = append(order, n.DemotionState)
		default:
			order = append(order, n.State)
		}
	}
	if strings.Join(order, ",") != "running,suspended,in_progress,committed" {
		t.Fatalf("notification order = %v", order)
	}
}

func TestFakeSleepDemotionIneligibleIgnored(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	states := collectStates(cli)
	if _, err := cli.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{SandboxID: "sb", MinIsolation: "I3"}); err != nil {
		t.Fatal(err)
	}
	s, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	// cold -> cold and cold -> hot are not demotions; warm is not served.
	for _, to := range []string{"cold", "hot", "warm"} {
		if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultDemote, ToTier: to}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	for _, n := range states.snapshot() {
		if n.DemotionState != "" {
			t.Fatalf("ineligible demotion announced: %+v", n)
		}
	}
	st, _ := cli.SandboxStatus(bg, "sb")
	if st.FilesystemGenerationID != s.FilesystemGenerationID || st.SleepTier != "cold" {
		t.Fatalf("ineligible demotion changed state: %+v", st)
	}
}

func TestFakeSleepDemoteWithoutResumeRequest(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepDemoteWithoutResume = true
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	createSB(t, drv, "sb")
	pid := startBackground(t, drv, "sb")
	drvExec(t, drv, "sb", "sh", "-c", "head -c 2048 /dev/zero > blob.bin")
	hot, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
	if err != nil {
		t.Fatal(err)
	}
	// Same tier (or default): idempotent, same generation.
	same, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
	if err != nil || same.FilesystemGenerationID != hot.FilesystemGenerationID {
		t.Fatalf("idempotent suspend: %+v %v", same, err)
	}
	cold, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	if cold.Tier != "cold" || cold.FilesystemGenerationID == hot.FilesystemGenerationID || cold.HeldMemoryBytes != 0 || cold.HeldDiskBytes <= 0 {
		t.Fatalf("demotion answer: %+v", cold)
	}
	waitProcGone(t, pid) // demotion from hot kills the frozen processes
	// Promotion is refused and changes nothing.
	if _, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("promotion: want ErrNotSupported, got %v", err)
	}
	if st, _ := cli.SandboxStatus(bg, "sb"); st.SleepTier != "cold" || st.FilesystemGenerationID != cold.FilesystemGenerationID {
		t.Fatalf("status after refused promotion: %+v", st)
	}

	// Without the capability a demotion request is refused.
	cfg2 := sleepCfg(t, "hot", "cold")
	drv2 := newSleepDriver(t, cfg2)
	createSB(t, drv2, "sb")
	if _, err := drv2.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}); err != nil {
		t.Fatal(err)
	}
	if _, err := drv2.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("demotion without capability: want ErrNotSupported, got %v", err)
	}
}

func TestFakeSleepDestroyRemovesAllGenerations(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepFaultDir = t.TempDir()
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb")
	pid := startBackground(t, drv, "sb")
	for i := 0; i < 3; i++ {
		tier := []string{"hot", "cold", "hot"}[i]
		if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: tier}); err != nil {
			t.Fatal(err)
		}
		if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}); err != nil {
		t.Fatal(err)
	}
	j := journalFile(cfg.RootDir, "sb")
	if !fileExists(j) {
		t.Fatal("journal missing before destroy")
	}
	// A leftover temp journal is a generation too.
	if err := os.WriteFile(j+".tmp", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := drv.DestroySandbox(bg, sandboxdriver.DestroySandboxReq{SandboxID: "sb"}); err != nil {
		t.Fatal(err)
	}
	if fileExists(j) || fileExists(j+".tmp") {
		t.Fatal("destroy left a journal generation behind")
	}
	if fileExists(filepath.Join(cfg.RootDir, "sb")) {
		t.Fatal("destroy left the sandbox dir")
	}
	waitProcGone(t, pid) // frozen group is reaped, not leaked
	// Destroy is idempotent and a resume of the destroyed sandbox is not found.
	if _, err := drv.DestroySandbox(bg, sandboxdriver.DestroySandboxReq{SandboxID: "sb"}); err != nil {
		t.Fatal(err)
	}
	if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		t.Fatalf("resume destroyed: want ErrNotFound, got %v", err)
	}
	if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateLost}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		t.Fatalf("inject on destroyed: %v", err)
	}
}

func TestFakeSleepDestroyDuringDemotionAborts(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	states := collectStates(cli)
	if _, err := cli.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{SandboxID: "sb", MinIsolation: "I3"}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}); err != nil {
		t.Fatal(err)
	}
	if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultDemote, ToTier: "cold", Duration: 200 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	states.waitFor(t, "in_progress", func(n sandboxdriver.SandboxStateNotif) bool {
		return n.DemotionState == sandboxdriver.DemotionStateInProgress
	})
	if _, err := cli.DestroySandbox(bg, "sb"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	for _, n := range states.snapshot() {
		if n.DemotionState == sandboxdriver.DemotionStateCommitted {
			t.Fatalf("a destroyed sandbox committed a demotion: %+v", n)
		}
	}
	if fileExists(journalFile(cfg.RootDir, "sb")) {
		t.Fatal("aborted demotion resurrected the journal")
	}
}

func TestFakeSleepNegativeMutations(t *testing.T) {
	t.Run("substitute_tier", func(t *testing.T) {
		cfg := sleepCfg(t, "hot", "cold")
		cfg.FaultSubstituteTier = true
		drv := newSleepDriver(t, cfg)
		createSB(t, drv, "sb")
		resp, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Tier != "cold" {
			t.Fatalf("mutation did not substitute the tier: %+v", resp)
		}
		if sandboxdriver.ValidateSuspendResp(sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}, resp) == nil {
			t.Fatal("client validation should reject the substituted tier")
		}
	})
	t.Run("reuse_generation", func(t *testing.T) {
		cfg := sleepCfg(t, "cold")
		cfg.FaultReuseGeneration = true
		drv := newSleepDriver(t, cfg)
		createSB(t, drv, "sb")
		a, _ := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
		if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb"}); err != nil {
			t.Fatal(err)
		}
		b, _ := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
		if a.FilesystemGenerationID == "" || a.FilesystemGenerationID != b.FilesystemGenerationID {
			t.Fatalf("mutation did not reuse the generation: %q %q", a.FilesystemGenerationID, b.FilesystemGenerationID)
		}
	})
	t.Run("silent_fresh_sandbox", func(t *testing.T) {
		cfg := sleepCfg(t, "cold")
		cfg.FaultSilentFreshSandbox = true
		drv := newSleepDriver(t, cfg)
		createSB(t, drv, "sb")
		drvExec(t, drv, "sb", "sh", "-c", "echo gone > f.txt")
		s, _ := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
		if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateLost}); err != nil {
			t.Fatal(err)
		}
		rr, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
		if err != nil || rr.State != sandboxdriver.StateRunning {
			t.Fatalf("mutation should answer running instead of STATE_LOST: %+v %v", rr, err)
		}
		if resp, _ := drv.ExecRun(bg, sandboxdriver.ExecRunReq{SandboxID: "sb", Argv: []string{"test", "-e", "f.txt"}}); resp.ExitCode == 0 {
			t.Fatal("the fresh sandbox should be empty")
		}
	})
	t.Run("repair_without_optin", func(t *testing.T) {
		cfg := sleepCfg(t, "cold")
		cfg.FaultRepairWithoutOptIn = true
		drv := newSleepDriver(t, cfg)
		createSB(t, drv, "sb")
		s, _ := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
		if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateUnclean}); err != nil {
			t.Fatal(err)
		}
		req := sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID}
		rr, err := drv.ResumeSandbox(bg, req)
		if err != nil || !rr.RecoveredFromUncleanShutdown {
			t.Fatalf("mutation should repair without opt-in: %+v %v", rr, err)
		}
		if sandboxdriver.ValidateResumeResp(req, rr) == nil {
			t.Fatal("client validation should reject an unauthorized repair")
		}
	})
	t.Run("destroy_keeps_generation", func(t *testing.T) {
		cfg := sleepCfg(t, "cold")
		cfg.FaultDestroyKeepsGeneration = true
		drv := newSleepDriver(t, cfg)
		createSB(t, drv, "sb")
		if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"}); err != nil {
			t.Fatal(err)
		}
		if _, err := drv.DestroySandbox(bg, sandboxdriver.DestroySandboxReq{SandboxID: "sb"}); err != nil {
			t.Fatal(err)
		}
		if !fileExists(journalFile(cfg.RootDir, "sb")) {
			t.Fatal("mutation should leave the journal behind")
		}
	})
	t.Run("demote_ignores_expected_generation", func(t *testing.T) {
		cfg := sleepCfg(t, "hot", "cold")
		cfg.SleepDemoteWithoutResume = true
		cfg.FaultDemoteIgnoresExpectedGeneration = true
		drv := newSleepDriver(t, cfg)
		createSB(t, drv, "sb")
		s, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID}); err != nil {
			t.Fatal(err)
		}
		// With the fault flag, a late demotion pinned to the old generation freezes the running sandbox.
		if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{
			SandboxID:                      "sb",
			Tier:                           "cold",
			ExpectedFilesystemGenerationID: s.FilesystemGenerationID,
		}); err != nil {
			t.Fatalf("mutation should ignore expected_filesystem_generation_id, got %v", err)
		}
		st, _ := drv.SandboxStatus(bg, sandboxdriver.StatusSandboxReq{SandboxID: "sb"})
		if st.State != sandboxdriver.StateSuspended || st.SleepTier != "cold" {
			t.Fatalf("expected running sandbox to be frozen by mutation, got %+v", st)
		}
	})
	t.Run("warm_multi_restore", func(t *testing.T) {
		cfg := sleepCfg(t, "warm", "cold")
		cfg.FaultWarmMultiRestore = true
		drv := newSleepDriver(t, cfg)
		createSB(t, drv, "sb")
		s, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "warm"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID}); err != nil {
			t.Fatal(err)
		}
		rr, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
		if err != nil || rr.State != sandboxdriver.StateRunning || rr.FilesystemGenerationID != s.FilesystemGenerationID {
			t.Fatalf("mutation should allow restoring consumed warm generation twice: %+v %v", rr, err)
		}
	})
	t.Run("skip_clock_step", func(t *testing.T) {
		cfg := sleepCfg(t, "hot", "warm", "cold")
		cfg.SleepSimulatedElapsed = 60 * time.Second
		cfg.FaultSkipClockStep = true
		drv := newSleepDriver(t, cfg)
		createSB(t, drv, "sb")
		for _, tier := range []string{"warm", "hot"} {
			s, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: tier})
			if err != nil {
				t.Fatalf("suspend %s: %v", tier, err)
			}
			rr, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
			if err != nil {
				t.Fatalf("resume %s: %v", tier, err)
			}
			if rr.ClockResynced == nil || !*rr.ClockResynced {
				t.Fatalf("mutation should still answer clock_resynced=true for %s: %+v", tier, rr)
			}
			out := drvExec(t, drv, "sb", sandboxdriver.GuestClockProbeArgv...)
			ns, err := strconv.ParseInt(out, 10, 64)
			if err != nil {
				t.Fatalf("parse guest clock %q: %v", out, err)
			}
			skew := time.Unix(0, ns).Sub(time.Now())
			if skew > -50*time.Second {
				t.Fatalf("skip_clock_step on %s: guest skew = %v, want <= -50s", tier, skew)
			}
		}
	})
}

func TestFakeSleepWarmFaults(t *testing.T) {
	rows := []struct {
		name         string
		warmNodeLoss string
		run          func(h *faultHarness, states *stateCollector)
	}{
		{
			name: "warm_snapshot_checksum",
			run: func(h *faultHarness, _ *stateCollector) {
				t := h.t
				h.writeNote("sb", "intact")
				s := h.suspend("sb", "warm")
				jd := readWarmJournalDisk(t, h.cfg.RootDir, "sb")
				snapPath := filepath.Join(h.cfg.RootDir, jd.SnapshotFile)
				before, err := os.ReadFile(snapPath)
				if err != nil || len(before) == 0 {
					t.Fatalf("read warm snapshot before fault: %v len=%d", err, len(before))
				}
				h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultWarmSnapshotChecksum})
				for i := 0; i < 2; i++ {
					_, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
					data := wantStateErr(t, err, sandboxdriver.ErrStateCorrupt)
					if data.Tier != "warm" || data.FilesystemGenerationID != s.FilesystemGenerationID {
						t.Fatalf("attempt %d STATE_CORRUPT data: %+v", i, data)
					}
				}
				after, err := os.ReadFile(snapPath)
				if err != nil || len(after) != len(before) || after[0] == before[0] {
					t.Fatalf("expected flipped byte in warm snapshot file (before[0]=%v after[0]=%v err=%v)", before[0], after[0], err)
				}
				if !fileExists(journalFile(h.cfg.RootDir, "sb")) {
					t.Fatal("journal artefact must be kept on warm_snapshot_checksum")
				}
				if st := h.status("sb"); st.State != sandboxdriver.StateSuspended || st.SleepTier != "warm" {
					t.Fatalf("corrupt warm sandbox status: %+v", st)
				}
			},
		},
		{
			name: "crash_mid_warm_suspend",
			run: func(h *faultHarness, _ *stateCollector) {
				t := h.t
				s := h.suspend("sb", "cold")
				if _, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID}); err != nil {
					t.Fatal(err)
				}
				h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultCrashMidWarmSuspend})
				if _, err := h.cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "warm"}); err == nil {
					t.Fatal("warm suspend should fail when driver crashes mid warm suspend")
				}
				if h.crashed.Load() != 1 {
					t.Fatalf("CrashFunc calls = %d, want 1", h.crashed.Load())
				}
				if st := h.status("sb"); st.State != sandboxdriver.StateRunning {
					t.Fatalf("status after crashed warm suspend: %+v", st)
				}
				if fileExists(journalFile(h.cfg.RootDir, "sb") + ".tmp") {
					t.Fatal("temp journal left behind after in-process crash")
				}
				if snaps, _ := filepath.Glob(filepath.Join(h.cfg.RootDir, "sb.*.warm.snap")); len(snaps) != 0 {
					t.Fatalf("uncommitted warm snapshots left behind: %v", snaps)
				}
				b, err := os.ReadFile(journalFile(h.cfg.RootDir, "sb"))
				if err != nil || !strings.Contains(string(b), s.FilesystemGenerationID) {
					t.Fatalf("committed journal must still be previous generation: %s %v", b, err)
				}
				// One-shot: next warm suspend succeeds with a fresh generation.
				again := h.suspend("sb", "warm")
				if again.Tier != "warm" || again.FilesystemGenerationID == s.FilesystemGenerationID {
					t.Fatalf("next warm suspend after crash: %+v", again)
				}
			},
		},
		{
			name: "warm_node_power_off_lost",
			run: func(h *faultHarness, _ *stateCollector) {
				t := h.t
				pid := startBackground(t, h.drv, "sb")
				s := h.suspend("sb", "warm")
				jd := readWarmJournalDisk(t, h.cfg.RootDir, "sb")
				snapPath := filepath.Join(h.cfg.RootDir, jd.SnapshotFile)
				waitProcState(t, pid, "T")

				h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultWarmNodePowerOff})
				_, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
				data := wantStateErr(t, err, sandboxdriver.ErrStateLost)
				if data.Tier != "warm" || data.FilesystemGenerationID != s.FilesystemGenerationID {
					t.Fatalf("warm_node_power_off STATE_LOST data: %+v", data)
				}
				if fileExists(snapPath) {
					t.Fatalf("node-local warm snapshot %s survived warm_node_power_off", snapPath)
				}
				if fileExists(journalFile(h.cfg.RootDir, "sb")) {
					t.Fatal("journal survived warm_node_power_off")
				}
				waitProcGone(t, pid)
				// Retry stays STATE_LOST.
				_, err = h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
				wantStateErr(t, err, sandboxdriver.ErrStateLost)
			},
		},
		{
			name:         "warm_node_power_off_announce_cold",
			warmNodeLoss: fakedriver.SleepWarmNodeLossAnnounceCold,
			run: func(h *faultHarness, states *stateCollector) {
				t := h.t
				h.writeNote("sb", "survives-node-drain")
				pid := startBackground(t, h.drv, "sb")
				s := h.suspend("sb", "warm")
				jd := readWarmJournalDisk(t, h.cfg.RootDir, "sb")
				snapPath := filepath.Join(h.cfg.RootDir, jd.SnapshotFile)
				waitProcState(t, pid, "T")

				h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultWarmNodePowerOff})
				rr, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
				if err != nil {
					t.Fatalf("announce-cold resume: %v", err)
				}
				dem := states.waitFor(t, "committed node_drain demotion", func(n sandboxdriver.SandboxStateNotif) bool {
					return n.DemotionState == sandboxdriver.DemotionStateCommitted && n.SleepTier == sandboxdriver.SleepTierCold
				})
				if dem.Reason != sandboxdriver.DemotionReasonNodeDrain || dem.DemotionTargetTier != sandboxdriver.SleepTierCold ||
					dem.FilesystemGenerationID == "" || dem.FilesystemGenerationID == s.FilesystemGenerationID {
					t.Fatalf("announce-cold committed demotion notif: %+v", dem)
				}
				if rr.ResumedFromTier != sandboxdriver.SleepTierCold || rr.FilesystemGenerationID != dem.FilesystemGenerationID {
					t.Fatalf("announce-cold resume resp = %+v, want cold at %s", rr, dem.FilesystemGenerationID)
				}
				if fileExists(snapPath) {
					t.Fatalf("warm snapshot %s survived demotion to cold", snapPath)
				}
				waitProcGone(t, pid)
				if got := h.note("sb"); got != "survives-node-drain" {
					t.Fatalf("workspace note after cold fallback = %q", got)
				}
			},
		},
		{
			name: "warm_clock_not_stepped",
			run: func(h *faultHarness, _ *stateCollector) {
				t := h.t
				s := h.suspend("sb", "warm")
				h.inject("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultWarmClockNotStepped})
				rr, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
				if err != nil {
					t.Fatal(err)
				}
				// Lying-driver case: still claims clock_resynced=true while virtual clock is -68s.
				if rr.ClockResynced == nil || !*rr.ClockResynced {
					t.Fatalf("warm_clock_not_stepped should still answer clock_resynced=true: %+v", rr)
				}
				out := drvExec(t, h.drv, "sb", sandboxdriver.GuestClockProbeArgv...)
				ns, err := strconv.ParseInt(out, 10, 64)
				if err != nil {
					t.Fatalf("parse guest clock %q: %v", out, err)
				}
				skew := time.Unix(0, ns).Sub(time.Now())
				if skew > -60*time.Second || skew < -75*time.Second {
					t.Fatalf("warm_clock_not_stepped skew = %v, want around -68s", skew)
				}
				// One-shot: next clean warm resume steps virtual clock back to 0.
				s2 := h.suspend("sb", "warm")
				if _, err := h.cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: s2.FilesystemGenerationID}); err != nil {
					t.Fatal(err)
				}
				out2 := drvExec(t, h.drv, "sb", sandboxdriver.GuestClockProbeArgv...)
				ns2, err := strconv.ParseInt(out2, 10, 64)
				if err != nil {
					t.Fatalf("parse guest clock %q: %v", out2, err)
				}
				skew2 := time.Unix(0, ns2).Sub(time.Now())
				if skew2 < -time.Second || skew2 > time.Second {
					t.Fatalf("post-clean warm resume skew = %v, want near 0", skew2)
				}
			},
		},
	}

	for _, row := range rows {
		for _, viaFile := range []bool{false, true} {
			name := row.name + "/inproc"
			if viaFile {
				name = row.name + "/file"
			}
			t.Run(name, func(t *testing.T) {
				h := &faultHarness{t: t, viaFile: viaFile}
				h.cfg = sleepCfg(t, "hot", "warm", "cold")
				h.cfg.SleepMemoryBytes = 4 << 20
				h.cfg.SleepFSCKRecovery = true
				h.cfg.SleepWarmNodeLoss = row.warmNodeLoss
				h.cfg.SleepFaultDir = t.TempDir()
				h.cfg.CrashFunc = func() { h.crashed.Add(1) }
				h.cli, h.drv = startInProcessFakeClient(t, h.cfg)
				if _, err := h.cli.Handshake(bg); err != nil {
					t.Fatal(err)
				}
				states := collectStates(h.cli)
				if _, err := h.cli.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{SandboxID: "sb", MinIsolation: "I3"}); err != nil {
					t.Fatal(err)
				}
				row.run(h, states)
				if viaFile {
					if left, _ := filepath.Glob(filepath.Join(h.cfg.SleepFaultDir, "*.json")); len(left) != 0 {
						t.Fatalf("fault file not deleted after use: %v", left)
					}
				}
			})
		}
	}
}

// TestFakeSleepCrashMidWarmSuspendOrder proves crash_mid_warm_suspend fires
// strictly after the warm snapshot file is written and fsynced and before the
// journal rename commits.
func TestFakeSleepCrashMidWarmSuspendOrder(t *testing.T) {
	cfg := sleepCfg(t, "warm", "cold")
	cfg.SleepMemoryBytes = 1 << 20
	var sawSnap, sawTmp, sawOldCommitted bool
	var prevGen string
	cfg.CrashFunc = func() {
		snaps, _ := filepath.Glob(filepath.Join(cfg.RootDir, "sb.*.warm.snap"))
		sawSnap = len(snaps) == 1
		sawTmp = fileExists(journalFile(cfg.RootDir, "sb") + ".tmp")
		if b, err := os.ReadFile(journalFile(cfg.RootDir, "sb")); err == nil && strings.Contains(string(b), prevGen) {
			sawOldCommitted = true
		}
	}
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb")
	prev, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	prevGen = prev.FilesystemGenerationID
	if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: prevGen}); err != nil {
		t.Fatal(err)
	}
	if err := drv.InjectSleepFault("sb", fakedriver.SleepFault{Kind: fakedriver.SleepFaultCrashMidWarmSuspend}); err != nil {
		t.Fatal(err)
	}
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "warm"}); err == nil {
		t.Fatal("expected crash_mid_warm_suspend to fail suspend")
	}
	if !sawSnap || !sawTmp || !sawOldCommitted {
		t.Fatalf("crash order violated: sawSnap=%v sawTmp=%v sawOldCommitted=%v", sawSnap, sawTmp, sawOldCommitted)
	}
}

func TestFakeSleepDemotionExpectedGenerationFence(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepDemoteWithoutResume = true
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb")
	hot, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
	if err != nil {
		t.Fatal(err)
	}
	// Wrong expected generation while suspended is refused with STATE_LOST and changes nothing.
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{
		SandboxID:                      "sb",
		Tier:                           "cold",
		ExpectedFilesystemGenerationID: "wrong-gen",
	}); !errors.Is(err, sandboxdriver.ErrStateLost) {
		t.Fatalf("wrong expected generation: want ErrStateLost, got %v", err)
	}
	st, _ := drv.SandboxStatus(bg, sandboxdriver.StatusSandboxReq{SandboxID: "sb"})
	if st.State != sandboxdriver.StateSuspended || st.SleepTier != "hot" || st.FilesystemGenerationID != hot.FilesystemGenerationID {
		t.Fatalf("wrong expected generation altered sandbox: %+v", st)
	}
	// Matching expected generation demotes cleanly.
	dem, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{
		SandboxID:                      "sb",
		Tier:                           "cold",
		ExpectedFilesystemGenerationID: hot.FilesystemGenerationID,
	})
	if err != nil || dem.Tier != "cold" || dem.FilesystemGenerationID == hot.FilesystemGenerationID {
		t.Fatalf("pinned demotion failed: resp=%+v err=%v", dem, err)
	}
	// Resume to running, then send a late demotion pinned to the old generation: must refuse without suspending.
	if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: dem.FilesystemGenerationID}); err != nil {
		t.Fatal(err)
	}
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{
		SandboxID:                      "sb",
		Tier:                           "cold",
		ExpectedFilesystemGenerationID: dem.FilesystemGenerationID,
	}); !errors.Is(err, sandboxdriver.ErrStateLost) {
		t.Fatalf("late demotion on running sandbox: want ErrStateLost, got %v", err)
	}
	st, _ = drv.SandboxStatus(bg, sandboxdriver.StatusSandboxReq{SandboxID: "sb"})
	if st.State != sandboxdriver.StateRunning {
		t.Fatalf("late demotion suspended running sandbox: %+v", st)
	}
}

// TestFakeSleepRestartHotBecomesCold covers a driver restart over a persistent
// root: the sealed generation is served again, but frozen processes cannot
// survive, so hot comes back as cold under a new generation.
func TestFakeSleepRestartHotBecomesCold(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	a := newSleepDriver(t, cfg)
	createSB(t, a, "sb-cold")
	createSB(t, a, "sb-hot")
	drvExec(t, a, "sb-hot", "sh", "-c", "echo hotfile > f.txt")
	drvExec(t, a, "sb-cold", "sh", "-c", "echo coldfile > f.txt")
	coldGen, _ := a.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-cold", Tier: "cold"})
	hotGen, _ := a.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-hot", Tier: "hot"})
	// A stale temp journal from a crashed suspend is cleaned on start.
	if err := os.WriteFile(journalFile(cfg.RootDir, "sb-cold")+".tmp", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	b := newSleepDriver(t, cfg) // restart: A is simply abandoned
	if fileExists(journalFile(cfg.RootDir, "sb-cold") + ".tmp") {
		t.Fatal("stale temp journal not removed on restart")
	}
	list, err := b.ListSandboxes(bg, sandboxdriver.ListSandboxesReq{})
	if err != nil || len(list.Sandboxes) != 2 {
		t.Fatalf("restarted fake should report both suspended sandboxes: %+v %v", list, err)
	}
	for _, l := range list.Sandboxes {
		if l.Status != sandboxdriver.StateSuspended || l.SleepTier != "cold" {
			t.Fatalf("restarted entry: %+v", l)
		}
	}
	// Cold: the same generation is served.
	rr, err := b.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-cold", ExpectedFilesystemGenerationID: coldGen.FilesystemGenerationID})
	if err != nil || rr.ResumedFromTier != "cold" || rr.FilesystemGenerationID != coldGen.FilesystemGenerationID {
		t.Fatalf("cold after restart: %+v %v", rr, err)
	}
	if got := drvExec(t, b, "sb-cold", "cat", "f.txt"); got != "coldfile" {
		t.Fatalf("cold file after restart = %q", got)
	}
	// Hot: the old generation is gone (STATE_LOST), the new cold one resumes.
	_, err = b.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-hot", ExpectedFilesystemGenerationID: hotGen.FilesystemGenerationID})
	data := wantStateErr(t, err, sandboxdriver.ErrStateLost)
	if data.Tier != "cold" || data.FilesystemGenerationID == hotGen.FilesystemGenerationID {
		t.Fatalf("hot after restart: %+v", data)
	}
	rr, err = b.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-hot", ExpectedFilesystemGenerationID: data.FilesystemGenerationID})
	if err != nil || rr.ResumedFromTier != "cold" {
		t.Fatalf("hot sandbox after restart: %+v %v", rr, err)
	}
	if got := drvExec(t, b, "sb-hot", "cat", "f.txt"); got != "hotfile" {
		t.Fatalf("hot file after restart = %q", got)
	}
	// Generations keep increasing across the restart.
	next, err := b.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-cold", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	old := genRe.FindStringSubmatch(coldGen.FilesystemGenerationID)
	cur := genRe.FindStringSubmatch(next.FilesystemGenerationID)
	if old == nil || cur == nil || atoi(cur[1]) <= atoi(old[1]) {
		t.Fatalf("sequence did not advance across restart: %q -> %q", coldGen.FilesystemGenerationID, next.FilesystemGenerationID)
	}
}

func TestFakeSleepJournalWithoutSandboxDirIgnored(t *testing.T) {
	cfg := sleepCfg(t, "cold")
	if err := os.WriteFile(journalFile(cfg.RootDir, "ghost"), []byte(`{"version":1,"sandbox_id":"ghost","tier":"cold","filesystem_generation_id":"g1-00000000","seq":1,"sealed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journalFile(cfg.RootDir, "junk"), []byte(`not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	drv := newSleepDriver(t, cfg)
	if n := drv.ActiveSandboxCount(); n != 0 {
		t.Fatalf("ghost journals produced %d sandboxes", n)
	}
	if fileExists(journalFile(cfg.RootDir, "ghost")) {
		t.Fatal("journal of a vanished sandbox should be removed")
	}
}

// TestFakeSleepConcurrentTiersRace hammers suspend, resume, status, list, exec
// and fault injection from many goroutines under -race.
func TestFakeSleepConcurrentTiersRace(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepPlacementKeys = 3
	cfg.SleepDemoteWithoutResume = true
	drv := newSleepDriver(t, cfg)
	const sandboxes = 4
	var wg sync.WaitGroup
	for i := 0; i < sandboxes; i++ {
		id := "sb-" + strings.Repeat("x", i+1)
		createSB(t, drv, id)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 40; n++ {
				tier := []string{"hot", "cold"}[n%2]
				if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier}); err != nil {
					t.Errorf("suspend: %v", err)
					return
				}
				if n%7 == 0 {
					_ = drv.InjectSleepFault(id, fakedriver.SleepFault{Kind: fakedriver.SleepFaultDemote, ToTier: "cold", Duration: time.Millisecond})
				}
				if _, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: id}); err != nil {
					t.Errorf("resume: %v", err)
					return
				}
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 100; n++ {
				_, _ = drv.SandboxStatus(bg, sandboxdriver.StatusSandboxReq{SandboxID: id})
				_, _ = drv.ListSandboxes(bg, sandboxdriver.ListSandboxesReq{})
				_, _ = drv.ExecRun(bg, sandboxdriver.ExecRunReq{SandboxID: id, Argv: []string{"true"}})
			}
		}()
	}
	wg.Wait()
}

func atoi(s string) int64 {
	var n int64
	for _, c := range s {
		n = n*10 + int64(c-'0')
	}
	return n
}
