package orchestrator_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func readRequestLog(t *testing.T, reqLog string) []loggedReq {
	t.Helper()
	f, err := os.Open(reqLog)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("open request log %q: %v", reqLog, err)
	}
	defer f.Close()
	var out []loggedReq
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r loggedReq
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("parse request log line %q: %v", sc.Text(), err)
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan request log: %v", err)
	}
	return out
}

func resumeRequestsFromLog(t *testing.T, reqLog string, fromIdx int) []sandboxdriver.ResumeSandboxReq {
	t.Helper()
	all := readRequestLog(t, reqLog)
	if fromIdx > len(all) {
		return nil
	}
	var out []sandboxdriver.ResumeSandboxReq
	for _, r := range all[fromIdx:] {
		if r.Method != sandboxdriver.MethodSandboxResume {
			continue
		}
		var req sandboxdriver.ResumeSandboxReq
		if err := json.Unmarshal(r.Params, &req); err != nil {
			t.Fatalf("unmarshal sandbox.resume params %s: %v", string(r.Params), err)
		}
		out = append(out, req)
	}
	return out
}

// snapshotDirHashes walks roots and returns a deterministic map of
// relative file paths to hex-encoded SHA-256 digests so tests can verify
// 0 bytes modified on disk.
func snapshotDirHashes(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	hashes := make(map[string]string)
	for idx, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, rerr := filepath.Rel(root, p)
			if rerr != nil {
				return rerr
			}
			key := fmt.Sprintf("%d:%s", idx, filepath.ToSlash(rel))
			if d.IsDir() {
				hashes[key] = "dir"
				return nil
			}
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			sum := sha256.Sum256(data)
			hashes[key] = hex.EncodeToString(sum[:])
			return nil
		})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("snapshotDirHashes(%s): %v", root, err)
		}
	}
	return hashes
}

func assertHashesEqual(t *testing.T, before, after map[string]string) {
	t.Helper()
	keys := make([]string, 0, len(before)+len(after))
	seen := make(map[string]bool)
	for k := range before {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range after {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		b, bok := before[k]
		a, aok := after[k]
		if bok != aok || b != a {
			t.Fatalf("disk state modified for %q: before=(%v,%s) after=(%v,%s)", k, bok, b, aok, a)
		}
	}
}

// TestRemoteSleepUncleanRecoveredOverwritesWorkspace verifies proposal I4:
// on STATE_UNCLEAN with allow_fsck_recovery (unset -> true) and a driver
// advertising fsck_recovery, yoke authorizes exactly ONE repair retry via
// consumed -> recovering, overwrites the workspace from suspended_snapshot_id
// (removing any post-snapshot planted file and restoring corrupted files),
// keeps environment state outside the workspace (HOME), re-applies the Mode B
// harness-home allowlist, runs the setup script, and delivers the recovery
// notice.
func TestRemoteSleepUncleanRecoveredOverwritesWorkspace(t *testing.T) {
	t.Run("native", func(t *testing.T) {
		driverRoot := t.TempDir()
		s := newSleepStack(t, "unclean-rec", sleepStackCfg{
			tiers:      []string{"cold"},
			driverArgs: []string{"--root", driverRoot, "--sleep-fsck-recovery"},
		})

		p1 := s.turn(t, 1)
		sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
		if p1.home != 1 || p1.runs != 1 || s.setupCompleted() != 1 {
			t.Fatalf("turn 1 = %+v setup=%d", p1, s.setupCompleted())
		}

		env := s.sleep(t)
		gen1 := s.activeGen(t, env.ID)

		// Plant dirty post-snapshot state inside workspace and a marker in HOME.
		wsDir := filepath.Join(driverRoot, sb1, "workspace")
		homeDir := filepath.Join(driverRoot, sb1, "home")
		plantedPath := filepath.Join(wsDir, "unclean_post_snapshot.txt")
		if err := os.WriteFile(plantedPath, []byte("dirty post-snapshot file\n"), 0o600); err != nil {
			t.Fatalf("plant post-snapshot file: %v", err)
		}
		if err := os.WriteFile(filepath.Join(wsDir, "src", "step1.txt"), []byte("CORRUPTED-BY-UNCLEAN-SHUTDOWN\n"), 0o600); err != nil {
			t.Fatalf("corrupt step1.txt: %v", err)
		}
		homeMarker := filepath.Join(homeDir, ".env_keep_marker")
		if err := os.WriteFile(homeMarker, []byte("keep-outside-workspace\n"), 0o600); err != nil {
			t.Fatalf("write home marker: %v", err)
		}

		s.inject(t, sb1, "state_unclean")
		wm := len(readRequestLog(t, s.reqLog))

		p2 := s.turn(t, 2)
		if got := s.orch.LiveRemoteSandboxID(s.agentID); got != sb1 {
			t.Fatalf("unclean recovery should keep sandbox %q, got %q", sb1, got)
		}
		if p2.ws != "step-1" {
			t.Fatalf("workspace was not overwritten from suspended_snapshot_id: ws=%q, want step-1", p2.ws)
		}
		if _, err := os.Stat(plantedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("post-snapshot planted file survived unclean recovery overwrite: stat err=%v", err)
		}
		if data, err := os.ReadFile(homeMarker); err != nil || string(data) != "keep-outside-workspace\n" {
			t.Fatalf("HOME marker outside workspace lost: data=%q err=%v", string(data), err)
		}
		if p2.home != 2 {
			t.Fatalf("HOME state not preserved across unclean recovery: home=%d, want 2", p2.home)
		}
		if p2.runs != 2 || s.setupCompleted() != 2 {
			// .setup_runs was captured in turn 1's snapshot (1 line); after workspace
			// overwrite from suspended_snapshot_id, the re-run appends line 2 and
			// setupCompleted increments to 2.
			t.Fatalf("setup script did not re-run after workspace overwrite: p2.runs=%d setupCompleted=%d", p2.runs, s.setupCompleted())
		}

		// Recovery notice delivered on turn 2 and persisted with wake_path=unclean_recovered.
		_, noticeCount := s.out(2)
		if noticeCount != 1 {
			t.Fatalf("turn 2 notice count = %d, want 1", noticeCount)
		}
		s.mu.Lock()
		texts := append([]string(nil), s.noticeTexts[2]...)
		s.mu.Unlock()
		if len(texts) == 0 || !strings.Contains(texts[0], "unclean shutdown") || !strings.Contains(texts[0], "workspace was restored from the last verified snapshot") {
			t.Fatalf("unexpected recovery notice text: %q", texts)
		}
		notices, err := s.ds.ListAgentNotices(s.agentID, 10)
		if err != nil || len(notices) == 0 {
			t.Fatalf("ListAgentNotices: len=%d err=%v", len(notices), err)
		}
		if notices[0].WakePath != orchestrator.WakePathUncleanRecovered || !notices[0].SnapshotRestored || !notices[0].SetupRan {
			t.Fatalf("persisted notice = %+v, want wake_path=%s snapshot_restored=true setup_ran=true", notices[0], orchestrator.WakePathUncleanRecovered)
		}

		// Exactly 2 resume RPCs: first with allow_fsck_recovery=false, second with true (NEVER a second repair).
		resumes := resumeRequestsFromLog(t, s.reqLog, wm)
		if len(resumes) != 2 {
			t.Fatalf("resume RPC count = %d, want 2 (%+v)", len(resumes), resumes)
		}
		if resumes[0].AllowFSCKRecovery || resumes[0].ExpectedFilesystemGenerationID != gen1.GenerationID {
			t.Fatalf("resume[0] = %+v, want allow_fsck_recovery=false gen=%s", resumes[0], gen1.GenerationID)
		}
		if !resumes[1].AllowFSCKRecovery || resumes[1].ExpectedFilesystemGenerationID != gen1.GenerationID {
			t.Fatalf("resume[1] = %+v, want allow_fsck_recovery=true gen=%s", resumes[1], gen1.GenerationID)
		}

		// Generations: gen1 superseded, new generation minted_by='recover' and state='consumed'.
		gens, err := s.ds.ListSleepGenerations(env.ID)
		if err != nil || len(gens) != 2 {
			t.Fatalf("ListSleepGenerations = %+v err=%v, want 2 rows", gens, err)
		}
		if gens[0].GenerationID != gen1.GenerationID || gens[0].State != store.SleepGenerationSuperseded {
			t.Fatalf("gens[0] = %+v, want superseded %s", gens[0], gen1.GenerationID)
		}
		if gens[1].MintedBy != store.SleepMintedByRecover || gens[1].State != store.SleepGenerationConsumed || gens[1].GenerationID == gen1.GenerationID {
			t.Fatalf("gens[1] = %+v, want minted_by=recover state=consumed fresh gen", gens[1])
		}

		// Wake event reports unclean_recovered.
		evs := s.wakeEvents()
		if len(evs) == 0 || evs[len(evs)-1]["wake_path"] != orchestrator.WakePathUncleanRecovered {
			t.Fatalf("wake events = %+v, want last wake_path=%s", evs, orchestrator.WakePathUncleanRecovered)
		}
		envAfter, err := s.ds.GetAgentEnvironment(s.agentID)
		if err != nil {
			t.Fatal(err)
		}
		if envAfter.LastWakePath != orchestrator.WakePathUncleanRecovered || envAfter.State != "running" {
			t.Fatalf("env after unclean recovery = %+v", envAfter)
		}
	})

	t.Run("mode_b_reapplies_harness_home_allowlist", func(t *testing.T) {
		driverRoot := t.TempDir()
		m := newModeBSleepStack(t, "unclean-modeb", "--root", driverRoot, "--sleep-fsck-recovery")
		sb1, _, _ := m.spawnAndTurn1(t)

		// Plant dirty workspace file, corrupt a.txt, and plant a rogue non-allowlisted file in Mode B harness home.
		wsDir := filepath.Join(driverRoot, sb1, "workspace")
		if err := os.WriteFile(filepath.Join(wsDir, "dirty_modeb.txt"), []byte("unclean\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wsDir, "a.txt"), []byte("CORRUPTED\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rogueHome := filepath.Join(driverRoot, sb1, "tmp", ".yoke", "home", ".claude", "rogue_unclean_file.txt")
		if err := os.MkdirAll(filepath.Dir(rogueHome), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rogueHome, []byte("rogue\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		m.injectFault(t, sb1, "state_unclean")
		if _, err := m.orch.Wake(m.ctx, orchestrator.WakeRequest{AgentID: m.agentID, Body: "WRITE:b.txt:after-recovery"}); err != nil {
			t.Fatalf("Wake(turn 2): %v", err)
		}
		if err := m.orch.ReconcileOnce(m.ctx); err != nil {
			t.Fatalf("ReconcileOnce(turn 2): %v", err)
		}
		waitForCondition(t, 120*time.Second, "Mode B unclean recovery turn 2 completed", func() bool {
			ts, err := m.ds.ListTasks(store.TaskFilter{AgentID: m.agentID, Limit: 10})
			if err != nil || len(ts) < 2 {
				return false
			}
			det, derr := m.ds.GetAgentDetail(m.agentID)
			return derr == nil && det.Agent.State == store.AgentStateIdleWarm && ts[0].Status == store.TaskStatusCompleted
		})

		if got := m.orch.LiveRemoteSandboxID(m.agentID); got != sb1 {
			t.Fatalf("Mode B unclean recovery should keep sandbox %q, got %q", sb1, got)
		}
		if _, err := os.Stat(filepath.Join(wsDir, "dirty_modeb.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Mode B dirty_modeb.txt survived unclean recovery: err=%v", err)
		}
		if data, err := os.ReadFile(filepath.Join(wsDir, "a.txt")); err != nil || strings.TrimSpace(string(data)) != "from-turn-1" {
			t.Fatalf("Mode B a.txt not restored from suspended_snapshot_id: data=%q err=%v", string(data), err)
		}
		if _, err := os.Stat(rogueHome); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Mode B rogue harness-home file survived allowlist re-application: err=%v", err)
		}
	})
}

// TestRemoteSleepUncleanWithoutOptInRehydrates verifies that when
// allow_fsck_recovery = false (or the driver does not advertise fsck_recovery),
// STATE_UNCLEAN never sends an opt-in repair resume, modifies 0 bytes of the
// suspended sandbox/journal before destroy, and falls back to rehydrate with
// reason state_unclean.
func TestRemoteSleepUncleanWithoutOptInRehydrates(t *testing.T) {
	allowFalse := false
	for _, tc := range []struct {
		name       string
		allowOpt   *bool
		driverFSCK bool
	}{
		{name: "config_opt_out", allowOpt: &allowFalse, driverFSCK: true},
		{name: "driver_without_fsck_capability", allowOpt: nil, driverFSCK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			driverRoot := t.TempDir()
			stateDir := t.TempDir()
			extraArgs := []string{"--root", driverRoot, "--sleep-state-dir", stateDir}
			if tc.driverFSCK {
				extraArgs = append(extraArgs, "--sleep-fsck-recovery")
			}
			s := newSleepStack(t, "unclean-noopt-"+tc.name, sleepStackCfg{
				tiers:             []string{"cold"},
				allowFSCKRecovery: tc.allowOpt,
				driverArgs:        extraArgs,
			})

			p1 := s.turn(t, 1)
			sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
			if p1.home != 1 || p1.runs != 1 {
				t.Fatalf("turn 1 = %+v", p1)
			}

			// Inject state_unclean BEFORE suspend so the journal is sealed as
			// unclean at suspend time; then wake without opt-in must touch 0 bytes.
			s.inject(t, sb1, "state_unclean")
			env := s.sleep(t)
			gen1 := s.activeGen(t, env.ID)

			beforeHashes := snapshotDirHashes(t, filepath.Join(driverRoot, sb1), stateDir)
			var preDestroyChecked bool
			s.orch.SetTestSleepFallbackBeforeDestroyHook(func(string) error {
				afterHashes := snapshotDirHashes(t, filepath.Join(driverRoot, sb1), stateDir)
				assertHashesEqual(t, beforeHashes, afterHashes)
				preDestroyChecked = true
				return nil
			})

			wm := len(readRequestLog(t, s.reqLog))
			p2 := s.turn(t, 2)
			if !preDestroyChecked {
				t.Fatalf("pre-destroy 0-bytes-modified hook never ran")
			}
			sb2 := s.orch.LiveRemoteSandboxID(s.agentID)
			if sb2 == "" || sb2 == sb1 {
				t.Fatalf("expected fresh rehydrated sandbox, got %q (old %q)", sb2, sb1)
			}
			assertDestroyed(t, s, sb1)
			if p2.ws != "step-1" {
				t.Fatalf("rehydrated workspace lost step-1: %+v", p2)
			}

			resumes := resumeRequestsFromLog(t, s.reqLog, wm)
			if len(resumes) != 1 || resumes[0].AllowFSCKRecovery || resumes[0].ExpectedFilesystemGenerationID != gen1.GenerationID {
				t.Fatalf("unexpected resume RPCs without opt-in: %+v", resumes)
			}
			evs := s.wakeEvents()
			if len(evs) == 0 || evs[len(evs)-1]["wake_path"] != orchestrator.WakePathRehydrateFallback ||
				evs[len(evs)-1]["fallback_reason"] != orchestrator.FallbackStateUnclean {
				t.Fatalf("wake events = %+v, want rehydrate_fallback/state_unclean", evs)
			}
		})
	}
}

// TestRemoteSleepUncleanRepairFailsRehydrates verifies that when the single
// opt-in repair retry fails (STATE_CORRUPT), yoke never attempts a second
// repair, marks the recovering row destroyed, destroys the sandbox, and falls
// back to rehydrate with reason repair_failed.
func TestRemoteSleepUncleanRepairFailsRehydrates(t *testing.T) {
	s := newSleepStack(t, "unclean-repfail", sleepStackCfg{
		tiers:      []string{"cold"},
		driverArgs: []string{"--sleep-fsck-recovery"},
	})

	p1 := s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	if p1.home != 1 || p1.runs != 1 {
		t.Fatalf("turn 1 = %+v", p1)
	}
	env := s.sleep(t)
	gen1 := s.activeGen(t, env.ID)

	s.inject(t, sb1, "state_unclean_repair_fails")
	wm := len(readRequestLog(t, s.reqLog))

	p2 := s.turn(t, 2)
	sb2 := s.orch.LiveRemoteSandboxID(s.agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected fresh rehydrated sandbox after repair_failed, got %q (old %q)", sb2, sb1)
	}
	assertDestroyed(t, s, sb1)
	if p2.ws != "step-1" || p2.runs != 2 || s.setupCompleted() != 2 {
		t.Fatalf("rehydrate after repair_failed = %+v setup=%d", p2, s.setupCompleted())
	}

	// Exactly 2 resumes: 1 normal + 1 opt-in repair (NEVER a second repair).
	resumes := resumeRequestsFromLog(t, s.reqLog, wm)
	if len(resumes) != 2 || resumes[0].AllowFSCKRecovery || !resumes[1].AllowFSCKRecovery {
		t.Fatalf("resume RPCs = %+v, want [allow=false, allow=true]", resumes)
	}
	evs := s.wakeEvents()
	if len(evs) == 0 || evs[len(evs)-1]["wake_path"] != orchestrator.WakePathRehydrateFallback ||
		evs[len(evs)-1]["fallback_reason"] != orchestrator.FallbackRepairFailed {
		t.Fatalf("wake events = %+v, want rehydrate_fallback/repair_failed", evs)
	}
	s.mu.Lock()
	texts := append([]string(nil), s.noticeTexts[2]...)
	s.mu.Unlock()
	if len(texts) == 0 || !strings.Contains(texts[0], "(repair_failed)") {
		t.Fatalf("expected (repair_failed) in turn 2 notice, got %q", texts)
	}
	gens, err := s.ds.ListSleepGenerations(env.ID)
	if err != nil || len(gens) != 1 || gens[0].GenerationID != gen1.GenerationID || gens[0].State != store.SleepGenerationDestroyed {
		t.Fatalf("generations after repair_failed = %+v err=%v, want gen1 destroyed", gens, err)
	}
}

// TestRetireAtEveryTierDestroysAll verifies proposal 6.4 and P5-I1:
// retiring a suspended agent at hot or cold NEVER resumes the sandbox,
// destroys it with remote_ref, removes fake sleep journals and sandbox list
// entries, marks ALL sleep_generations rows destroyed, and cleans up Zone 1
// private storage.
func TestRetireAtEveryTierDestroysAll(t *testing.T) {
	for _, tier := range []string{"hot", "cold"} {
		t.Run(tier, func(t *testing.T) {
			driverRoot := t.TempDir()
			stateDir := t.TempDir()
			s := newSleepStack(t, "retire-"+tier, sleepStackCfg{
				tiers:      []string{tier},
				driverArgs: []string{"--root", driverRoot, "--sleep-state-dir", stateDir},
			})

			s.turn(t, 1)
			sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
			env := s.sleep(t)
			if env.SleepTier != tier || env.State != "suspended" {
				t.Fatalf("env after %s sleep = %+v", tier, env)
			}
			journalPath := filepath.Join(stateDir, sb1+".sleep.json")
			if _, err := os.Stat(journalPath); err != nil {
				t.Fatalf("expected sleep journal %s before retire: %v", journalPath, err)
			}

			wm := len(readRequestLog(t, s.reqLog))
			if _, err := s.orch.RetireAgent(s.ctx, s.agentID, store.RetireCascade); err != nil {
				t.Fatalf("RetireAgent(%s): %v", tier, err)
			}

			// P5-I1: ZERO sandbox.resume RPCs during retire!
			if resumes := resumeRequestsFromLog(t, s.reqLog, wm); len(resumes) != 0 {
				t.Fatalf("P5-I1 VIOLATION: retire sent %d sandbox.resume RPC(s): %+v", len(resumes), resumes)
			}
			// Verify ref-carrying sandbox.destroy was sent.
			foundDestroyWithRef := false
			for _, r := range readRequestLog(t, s.reqLog)[wm:] {
				if r.Method != sandboxdriver.MethodSandboxDestroy {
					continue
				}
				var req sandboxdriver.DestroySandboxReq
				if err := json.Unmarshal(r.Params, &req); err == nil && req.SandboxID == sb1 && req.RemoteRef != "" {
					foundDestroyWithRef = true
				}
			}
			if !foundDestroyWithRef {
				t.Fatalf("expected ref-carrying sandbox.destroy for %s during retire", sb1)
			}

			// Fake driver sandbox list empty and journal gone on disk.
			list, err := s.prov.ListSandboxes(s.ctx, sandboxdriver.ListSandboxesReq{})
			if err != nil {
				t.Fatalf("ListSandboxes: %v", err)
			}
			if len(list.Sandboxes) != 0 {
				t.Fatalf("expected empty sandbox list after retire, got %+v", list.Sandboxes)
			}
			if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("sleep journal survived retire: stat err=%v", err)
			}

			// ALL sleep_generations rows destroyed, env retired and cleared.
			gens, err := s.ds.ListSleepGenerations(env.ID)
			if err != nil || len(gens) == 0 {
				t.Fatalf("ListSleepGenerations = %+v err=%v", gens, err)
			}
			for _, g := range gens {
				if g.State != store.SleepGenerationDestroyed {
					t.Fatalf("generation %s not destroyed on retire: %+v", g.GenerationID, g)
				}
			}
			envAfter, err := s.ds.GetAgentEnvironment(s.agentID)
			if err != nil {
				t.Fatal(err)
			}
			if envAfter.State != "retired" || envAfter.SandboxID != "" || envAfter.RemoteRef != "" ||
				envAfter.SleepTier != "" || envAfter.FilesystemGenerationID != "" {
				t.Fatalf("env after retire = %+v", envAfter)
			}
			// Zone 1 private store cleaned up: VerifySnapshot on old snapshot must fail.
			if err := s.bs.VerifySnapshot(s.ctx, env.WorkspaceID, env.LastSnapshotID); err == nil {
				t.Fatalf("Zone 1 private store survived retire for workspace %s", env.WorkspaceID)
			}
		})
	}
}

// TestRetireSuspendedReapPendingRetries verifies that when destroying a
// suspended sandbox fails during retire, yoke stays reap_pending with
// sandbox_id/remote_ref preserved, never resumes, and ProcessPendingRemoteReapsOnce
// retries the ref-carrying destroy and marks all generations destroyed once
// the driver answers success.
func TestRetireSuspendedReapPendingRetries(t *testing.T) {
	driverRoot := t.TempDir()
	stateDir := t.TempDir()
	s := newSleepStack(t, "retire-reap", sleepStackCfg{
		tiers:      []string{"cold"},
		driverArgs: []string{"--root", driverRoot, "--sleep-state-dir", stateDir, "--fault-destroy-count", "1"},
	})

	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	env := s.sleep(t)
	journalPath := filepath.Join(stateDir, sb1+".sleep.json")

	wm := len(readRequestLog(t, s.reqLog))
	if _, err := s.orch.RetireAgent(s.ctx, s.agentID, store.RetireCascade); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	if resumes := resumeRequestsFromLog(t, s.reqLog, wm); len(resumes) != 0 {
		t.Fatalf("P5-I1 VIOLATION: retire with failed destroy sent sandbox.resume: %+v", resumes)
	}

	envMid, err := s.ds.GetAgentEnvironment(s.agentID)
	if err != nil {
		t.Fatal(err)
	}
	if envMid.State != "reap_pending" || envMid.SandboxID != sb1 || envMid.RemoteRef == "" {
		t.Fatalf("expected reap_pending with ref preserved after destroy fault, got %+v", envMid)
	}
	listMid, err := s.prov.ListSandboxes(s.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil || len(listMid.Sandboxes) != 1 {
		t.Fatalf("expected sandbox still present during reap_pending, list=%+v err=%v", listMid.Sandboxes, err)
	}

	// Retry via ProcessPendingRemoteReapsOnce: second destroy succeeds without resuming.
	s.adv(2 * time.Minute)
	reaped, err := s.orch.ProcessPendingRemoteReapsOnce(s.ctx)
	if err != nil || reaped != 1 {
		t.Fatalf("ProcessPendingRemoteReapsOnce = (%d, %v), want (1, nil)", reaped, err)
	}
	if resumes := resumeRequestsFromLog(t, s.reqLog, wm); len(resumes) != 0 {
		t.Fatalf("P5-I1 VIOLATION: reap retry sent sandbox.resume: %+v", resumes)
	}

	envAfter, err := s.ds.GetAgentEnvironment(s.agentID)
	if err != nil {
		t.Fatal(err)
	}
	if envAfter.State != "retired" || envAfter.SandboxID != "" || envAfter.RemoteRef != "" ||
		envAfter.SleepTier != "" || envAfter.FilesystemGenerationID != "" {
		t.Fatalf("env after reap_pending retry = %+v", envAfter)
	}
	gens, err := s.ds.ListSleepGenerations(env.ID)
	if err != nil || len(gens) == 0 {
		t.Fatalf("ListSleepGenerations = %+v err=%v", gens, err)
	}
	for _, g := range gens {
		if g.State != store.SleepGenerationDestroyed {
			t.Fatalf("generation %s not destroyed after reap retry: %+v", g.GenerationID, g)
		}
	}
	listAfter, err := s.prov.ListSandboxes(s.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil || len(listAfter.Sandboxes) != 0 {
		t.Fatalf("expected empty sandbox list after reap retry, list=%+v err=%v", listAfter.Sandboxes, err)
	}
	if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sleep journal survived reap retry: stat err=%v", err)
	}
}

// restartableSleepDaemon builds a second daemon instance pointing at the same
// SQLite DB, shadow/private stores, repo, and driver state directory so
// startup reconcile across daemon and/or driver restarts can be tested end-to-end.
type restartableSleepEnv struct {
	driverBin  string
	tmp        string
	repo       string
	dbPath     string
	driverRoot string
	stateDir   string
	faultDir   string
	specName   string
	specTOML   string
	specIdx    *spec.Index
	agentID    string
	clockMu    sync.Mutex
	cur        time.Time
	totalTurns int
}

func newRestartableSleepEnv(t *testing.T, name string) *restartableSleepEnv {
	t.Helper()
	orchestrator.ParallelTest(t)
	tmp := t.TempDir()
	specTOML := specWithSections(name, `[execution.sandbox]
setup_script = """
echo run >> .setup_runs
"""
setup_timeout = "30s"
`)
	return &restartableSleepEnv{
		driverBin:  buildFakeDriverBin(t),
		tmp:        tmp,
		repo:       initTestGitRepo(t),
		dbPath:     filepath.Join(tmp, "daemon.db"),
		driverRoot: filepath.Join(tmp, "driver-root"),
		stateDir:   filepath.Join(tmp, "sleep-state"),
		faultDir:   filepath.Join(tmp, "faults"),
		specName:   name,
		specTOML:   specTOML,
		specIdx:    initCommittedSpecIndex(t, map[string]string{name + ".toml": specTOML}, nil),
		agentID:    "agt_" + name,
		cur:        time.Now().UTC(),
	}
}

func (e *restartableSleepEnv) clock() time.Time {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	return e.cur
}

func (e *restartableSleepEnv) adv(d time.Duration) {
	e.clockMu.Lock()
	e.cur = e.cur.Add(d)
	e.clockMu.Unlock()
}

type daemonInstance struct {
	ds          *store.DaemonStore
	prov        *remote.Provider
	bs          *workspace.GitBundleStore
	adp         *native.Adapter
	orch        *orchestrator.Orchestrator
	reqLog      string
	mu          sync.Mutex
	events      []adapter.Event
	bashOut     map[int]string
	notices     map[int]int
	noticeTexts map[int][]string
	turnCount   int
}

func (e *restartableSleepEnv) startDaemon(t *testing.T, sleepTiers []string, driverTiers string) *daemonInstance {
	t.Helper()
	_ = os.MkdirAll(e.driverRoot, 0o700)
	_ = os.MkdirAll(e.stateDir, 0o700)
	_ = os.MkdirAll(e.faultDir, 0o700)
	reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
	ds, err := store.OpenDaemonStore(e.dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	driverArgs := []string{
		"--root", e.driverRoot,
		"--sleep-state-dir", e.stateDir,
		"--isolation", "I3,I4",
		"--attestation-source", "driver_probe",
		"--request-log", reqLog,
		"--sleep-tiers", driverTiers,
		"--sleep-memory-bytes", "8388608",
		"--sleep-placement-keys", "2",
		"--sleep-fault-dir", e.faultDir,
	}
	prov, err := remote.NewProvider(remote.Config{
		Name: "cloud", DriverBin: e.driverBin, DriverArgs: driverArgs,
		MinIsolation: "I3", DisableKeepalive: true, PollInterval: 200 * time.Millisecond,
	})
	if err != nil {
		_ = ds.Close()
		t.Fatalf("remote.NewProvider: %v", err)
	}
	inst := &daemonInstance{
		ds: ds, prov: prov, reqLog: reqLog,
		bashOut: map[int]string{}, notices: map[int]int{}, noticeTexts: map[int][]string{},
	}
	llm := &scriptedLLMProvider{fn: func(_ context.Context, _ int, req provider.GenerateRequest) (provider.GenerateResult, error) {
		e.clockMu.Lock()
		step := e.totalTurns + 1
		e.clockMu.Unlock()
		last := req.Messages[len(req.Messages)-1]
		for _, part := range last.Parts {
			if part.FunctionResponse == nil {
				continue
			}
			if part.FunctionResponse.Name == "bash" {
				noticeCount := 0
				var texts []string
				for _, m := range req.Messages {
					for _, p := range m.Parts {
						noticeCount += strings.Count(p.Text, wakeNoticeMarker)
						if strings.Contains(p.Text, wakeNoticeMarker) {
							texts = append(texts, p.Text)
						}
					}
				}
				inst.mu.Lock()
				inst.bashOut[step] = fmt.Sprintf("%v", part.FunctionResponse.Response)
				inst.notices[step] = noticeCount
				inst.noticeTexts[step] = texts
				inst.mu.Unlock()
				args, _ := json.Marshal(map[string]string{"path": fmt.Sprintf("src/step%d.txt", step), "content": fmt.Sprintf("step-%d\n", step)})
				return provider.GenerateResult{Parts: []store.MessagePart{{FunctionCall: &store.FunctionCall{ID: fmt.Sprintf("w%d", step), Name: "write", Args: args}}}}, nil
			}
			e.clockMu.Lock()
			e.totalTurns++
			e.clockMu.Unlock()
			inst.mu.Lock()
			inst.turnCount++
			inst.mu.Unlock()
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: fmt.Sprintf("done %d", step)}}}, nil
		}
		args, _ := json.Marshal(map[string]string{"command": sleepProbe})
		return provider.GenerateResult{Parts: []store.MessagePart{{FunctionCall: &store.FunctionCall{ID: fmt.Sprintf("p%d", step), Name: "bash", Args: args}}}}, nil
	}}
	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(e.tmp, "data")
	baseCfg.Model = "test-model"
	adp, err := native.New(native.Config{Store: ds, Provider: llm, BaseConfig: baseCfg, SessionsDir: filepath.Join(e.tmp, "sessions"), Now: e.clock})
	if err != nil {
		_ = prov.Close()
		_ = ds.Close()
		t.Fatalf("native.New: %v", err)
	}
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(e.tmp, "shadow"),
		PrivateStoreDir: filepath.Join(e.tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: e.clock},
		Now:             e.clock,
	})
	bs.SetPersistSnapshots(true)
	orch, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, e.tmp, adp), BundleStore: bs, SpecIndex: e.specIdx,
		DefaultRemoteDriver: "cloud", RemoteIdleTimeout: 2 * time.Minute, MemoryRootDir: filepath.Join(e.tmp, "mem"),
		Leader:             orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: e.clock},
		RemoteDrivers:      []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		SleepTiers:         sleepTiers,
		SleepResumeTimeout: 20 * time.Second,
		EventSink: adapter.CallbackSink{OnEvent: func(ev adapter.Event) {
			inst.mu.Lock()
			inst.events = append(inst.events, ev)
			inst.mu.Unlock()
		}},
		Now: e.clock,
	})
	if err != nil {
		_ = adp.Close()
		_ = bs.Close(context.Background())
		_ = prov.Close()
		_ = ds.Close()
		t.Fatalf("orchestrator.New: %v", err)
	}
	inst.adp = adp
	inst.bs = bs
	inst.orch = orch
	if ok, err := orch.Leader().TryAcquire(e.clock()); err != nil || !ok {
		inst.stop()
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	return inst
}

func (d *daemonInstance) stop() {
	if d == nil {
		return
	}
	d.orch.Stop()
	_ = d.adp.Close()
	_ = d.bs.Close(context.Background())
	_ = d.prov.Close()
	_ = d.ds.Close()
}

func (d *daemonInstance) runTurn(t *testing.T, ctx context.Context, env *restartableSleepEnv, turnNum int, first bool) probeOut {
	t.Helper()
	d.mu.Lock()
	wantTurns := d.turnCount + 1
	d.mu.Unlock()
	if first {
		if _, err := d.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID: env.agentID, Name: env.agentID, SpecRef: env.specName, WorkDir: env.repo, Prompt: "turn 1",
		}); err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
	} else {
		if _, err := d.orch.Wake(ctx, orchestrator.WakeRequest{AgentID: env.agentID, Body: fmt.Sprintf("turn %d", turnNum)}); err != nil {
			t.Fatalf("Wake: %v", err)
		}
	}
	if err := d.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		done := d.turnCount >= wantTurns
		d.mu.Unlock()
		if done {
			det, derr := d.ds.GetAgentDetail(env.agentID)
			if derr == nil && det.Agent.State == store.AgentStateIdleWarm &&
				det.Environment != nil && det.Environment.LastSnapshotID != "" {
				d.mu.Lock()
				out := d.bashOut[turnNum]
				d.mu.Unlock()
				return parseProbe(t, out)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	det, derr := d.ds.GetAgentDetail(env.agentID)
	d.mu.Lock()
	tc := d.turnCount
	evCount := len(d.events)
	d.mu.Unlock()
	t.Fatalf("timed out waiting for turn %d completed: turnCount=%d want=%d events=%d det=%+v err=%v",
		turnNum, tc, wantTurns, evCount, det, derr)
	return probeOut{}
}

func (d *daemonInstance) wakeEvents() []map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []map[string]any
	for _, ev := range d.events {
		if ev.Type == orchestrator.EventTypeRemoteSleepWake {
			out = append(out, ev.Payload)
		}
	}
	return out
}

// TestReconcileKeepsSuspendedAcrossDaemonRestart verifies QS.5:
// across a clean daemon + driver restart with persisted cold state, startup
// reconcile keeps the recorded tier and generation without resuming, and the
// next wake takes a clean cold_wake on the same sandbox preserving HOME and
// skipping the setup script.
func TestReconcileKeepsSuspendedAcrossDaemonRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()

	env := newRestartableSleepEnv(t, "reconcile-keep")
	d1 := env.startDaemon(t, []string{"cold"}, "hot,cold")

	p1 := d1.runTurn(t, ctx, env, 1, true)
	sb1 := d1.orch.LiveRemoteSandboxID(env.agentID)
	if p1.home != 1 || p1.runs != 1 {
		d1.stop()
		t.Fatalf("turn 1 = %+v", p1)
	}

	env.adv(3 * time.Minute)
	if err := d1.orch.ReconcileOnce(ctx); err != nil {
		d1.stop()
		t.Fatalf("ReconcileOnce(sleep): %v", err)
	}
	envSleep, err := d1.ds.GetAgentEnvironment(env.agentID)
	if err != nil || envSleep.State != "suspended" || envSleep.SleepTier != "cold" {
		d1.stop()
		t.Fatalf("env after cold sleep = %+v err=%v", envSleep, err)
	}
	gen1, err := d1.ds.ActiveSleepGeneration(envSleep.ID)
	if err != nil {
		d1.stop()
		t.Fatalf("ActiveSleepGeneration before restart: %v", err)
	}

	// Cleanly shut down daemon #1 + driver #1.
	d1.stop()

	// Verify shutdown left the suspended environment intact in SQLite BEFORE d2 starts.
	dsCheck, err := store.OpenDaemonStore(env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	envPreRec, err := dsCheck.GetAgentEnvironment(env.agentID)
	_ = dsCheck.Close()
	if err != nil {
		t.Fatal(err)
	}
	if envPreRec.State != "suspended" || envPreRec.SandboxID != sb1 ||
		envPreRec.SleepTier != "cold" || envPreRec.FilesystemGenerationID != gen1.GenerationID {
		t.Fatalf("shutdown altered suspended environment: %+v", envPreRec)
	}

	// Start daemon #2 + driver #2 on the same DB and state directory.
	env.adv(15 * time.Minute) // expire d1's leader lease so d2 acquires cleanly
	d2 := env.startDaemon(t, []string{"cold"}, "hot,cold")
	defer d2.stop()

	if _, err := d2.orch.ReconcileRemoteAgentsOnStartup(ctx); err != nil {
		t.Fatalf("ReconcileRemoteAgentsOnStartup: %v", err)
	}
	// Startup reconcile (both OnAcquire and explicit call) MUST NEVER resume a suspended sandbox!
	if resumes := resumeRequestsFromLog(t, d2.reqLog, 0); len(resumes) != 0 {
		t.Fatalf("reconcile resumed suspended sandbox: %+v", resumes)
	}
	envPostRec, err := d2.ds.GetAgentEnvironment(env.agentID)
	if err != nil {
		t.Fatal(err)
	}
	if envPostRec.State != "suspended" || envPostRec.SleepTier != "cold" ||
		envPostRec.FilesystemGenerationID != gen1.GenerationID || envPostRec.SleepFallbackReason != "" {
		t.Fatalf("reconcile altered valid suspended state: %+v", envPostRec)
	}
	if gAfter, err := d2.ds.ActiveSleepGeneration(envSleep.ID); err != nil || gAfter.GenerationID != gen1.GenerationID {
		t.Fatalf("active generation lost across restart reconcile: %+v err=%v", gAfter, err)
	}

	// Next turn must take a clean cold_wake on the SAME sandbox, preserving HOME and skipping setup.
	p2 := d2.runTurn(t, ctx, env, 2, false)
	if got := d2.orch.LiveRemoteSandboxID(env.agentID); got != sb1 {
		t.Fatalf("cold wake after restart did not keep sandbox %q, got %q", sb1, got)
	}
	if p2.home != 2 || p2.runs != 1 || p2.ws != "step-1" {
		t.Fatalf("cold wake after restart lost environment or re-ran setup: p1=%+v p2=%+v", p1, p2)
	}
	evs := d2.wakeEvents()
	if len(evs) == 0 || evs[len(evs)-1]["wake_path"] != orchestrator.WakePathCold {
		t.Fatalf("wake events = %+v, want cold_wake", evs)
	}
}

// TestReconcileDriverRestartAdvertLost verifies QS.5 on driver restart:
//   - advert_lost: when the recorded tier is no longer advertised after driver
//     restart, reconcile marks sleep_fallback_reason = "advert_lost" without
//     resuming; the next wake takes rehydrate_fallback with reason advert_lost
//     and sends 0 sandbox.resume RPCs.
//   - mismatch: when the driver restarts and reports a different tier/generation
//     (e.g. hot rewritten to cold with a new generation), reconcile marks
//     sleep_fallback_reason = "mismatch" without resuming; the next wake takes
//     rehydrate_fallback with reason mismatch and sends 0 sandbox.resume RPCs.
func TestReconcileDriverRestartAdvertLost(t *testing.T) {
	cases := []struct {
		name           string
		sleepTier      string
		restartDrvTier string
		wantReason     string
	}{
		{
			name:           "advert_lost",
			sleepTier:      "cold",
			restartDrvTier: "hot", // cold no longer advertised
			wantReason:     orchestrator.FallbackAdvertLost,
		},
		{
			name:           "generation_mismatch",
			sleepTier:      "hot",
			restartDrvTier: "hot,cold", // hot still advertised, but fake driver rewrote hot journal to cold + new gen
			wantReason:     orchestrator.FallbackMismatch,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
			defer cancel()

			env := newRestartableSleepEnv(t, "reconcile-"+tc.name)
			d1 := env.startDaemon(t, []string{tc.sleepTier}, "hot,cold")

			p1 := d1.runTurn(t, ctx, env, 1, true)
			sb1 := d1.orch.LiveRemoteSandboxID(env.agentID)
			if p1.home != 1 || p1.runs != 1 {
				d1.stop()
				t.Fatalf("turn 1 = %+v", p1)
			}

			env.adv(3 * time.Minute)
			if err := d1.orch.ReconcileOnce(ctx); err != nil {
				d1.stop()
				t.Fatalf("ReconcileOnce(sleep): %v", err)
			}
			envSleep, err := d1.ds.GetAgentEnvironment(env.agentID)
			if err != nil || envSleep.State != "suspended" || envSleep.SleepTier != tc.sleepTier {
				d1.stop()
				t.Fatalf("env after sleep = %+v err=%v", envSleep, err)
			}
			d1.stop()

			// Restart daemon + driver with the changed tier/generation state.
			env.adv(15 * time.Minute)
			d2 := env.startDaemon(t, []string{tc.sleepTier}, tc.restartDrvTier)
			defer d2.stop()

			if _, err := d2.orch.ReconcileRemoteAgentsOnStartup(ctx); err != nil {
				t.Fatalf("ReconcileRemoteAgentsOnStartup: %v", err)
			}
			// Reconcile must NEVER resume the sandbox.
			if resumes := resumeRequestsFromLog(t, d2.reqLog, 0); len(resumes) != 0 {
				t.Fatalf("reconcile resumed sandbox on %s: %+v", tc.name, resumes)
			}
			envPostRec, err := d2.ds.GetAgentEnvironment(env.agentID)
			if err != nil {
				t.Fatal(err)
			}
			if envPostRec.State != "suspended" || envPostRec.SleepFallbackReason != tc.wantReason {
				t.Fatalf("env after reconcile(%s) = state:%q reason:%q, want suspended/%q",
					tc.name, envPostRec.State, envPostRec.SleepFallbackReason, tc.wantReason)
			}
			if _, err := d2.ds.ActiveSleepGeneration(envSleep.ID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("active generation survived reconcile(%s): err=%v", tc.name, err)
			}

			// Next turn MUST take rehydrate_fallback with wantReason and 0 resume RPCs.
			p2 := d2.runTurn(t, ctx, env, 2, false)
			sb2 := d2.orch.LiveRemoteSandboxID(env.agentID)
			if sb2 == "" || sb2 == sb1 {
				t.Fatalf("expected fresh rehydrated sandbox after %s, got %q (old %q)", tc.name, sb2, sb1)
			}
			if p2.ws != "step-1" {
				t.Fatalf("rehydrated workspace lost step-1: %+v", p2)
			}
			if resumes := resumeRequestsFromLog(t, d2.reqLog, 0); len(resumes) != 0 {
				t.Fatalf("expected 0 resume RPCs on %s fallback, got %+v", tc.name, resumes)
			}
			evs := d2.wakeEvents()
			if len(evs) == 0 || evs[len(evs)-1]["wake_path"] != orchestrator.WakePathRehydrateFallback ||
				evs[len(evs)-1]["fallback_reason"] != tc.wantReason {
				t.Fatalf("wake events = %+v, want rehydrate_fallback/%s", evs, tc.wantReason)
			}
		})
	}
}

// TestOrphanScanReapsUnownedSuspended verifies that ScanOrphanSandboxesOnce
// reaps unowned suspended sandboxes (at both hot and cold tiers) after the
// grace period without resuming them, while keeping owned suspended sandboxes.
func TestOrphanScanReapsUnownedSuspended(t *testing.T) {
	s := newSleepStack(t, "orphan-susp", sleepStackCfg{
		tiers:             []string{"hot"},
		orphanGracePeriod: 1 * time.Minute,
	})

	// 1. Owned suspended sandbox (must be kept).
	s.turn(t, 1)
	ownedSbID := s.orch.LiveRemoteSandboxID(s.agentID)
	envOwned := s.sleep(t)
	if envOwned.State != "suspended" {
		t.Fatalf("owned env not suspended: %+v", envOwned)
	}

	// 2. Unowned suspended sandboxes at both hot and cold tiers (stamped with this
	//    driver's own generated run ID by CreateSandbox, with no owning env row).
	unownedHot, err := s.prov.CreateSandbox(s.ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		Labels:       map[string]string{"yoke-agent-id": "agt_unowned_hot"},
	})
	if err != nil {
		t.Fatalf("CreateSandbox(unownedHot): %v", err)
	}
	if _, err := s.prov.SuspendSandboxTier(s.ctx, unownedHot.SandboxID, sandboxdriver.SleepTierHot); err != nil {
		t.Fatalf("SuspendSandboxTier(unownedHot): %v", err)
	}
	s.prov.DetachSandbox(unownedHot.SandboxID)

	unownedCold, err := s.prov.CreateSandbox(s.ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		Labels:       map[string]string{"yoke-agent-id": "agt_unowned_cold"},
	})
	if err != nil {
		t.Fatalf("CreateSandbox(unownedCold): %v", err)
	}
	if _, err := s.prov.SuspendSandboxTier(s.ctx, unownedCold.SandboxID, sandboxdriver.SleepTierCold); err != nil {
		t.Fatalf("SuspendSandboxTier(unownedCold): %v", err)
	}
	s.prov.DetachSandbox(unownedCold.SandboxID)

	// Advance clock past OrphanGracePeriod (1m) while staying well inside LeaseTTL (10m).
	s.adv(2 * time.Minute)
	wm := len(readRequestLog(t, s.reqLog))

	report, err := s.orch.ScanOrphanSandboxesOnce(s.ctx)
	if err != nil {
		t.Fatalf("ScanOrphanSandboxesOnce: %v", err)
	}
	if len(report.Reaped) != 2 {
		t.Fatalf("reaped = %+v, want 2 unowned suspended sandboxes", report.Reaped)
	}
	if resumes := resumeRequestsFromLog(t, s.reqLog, wm); len(resumes) != 0 {
		t.Fatalf("orphan scan resumed suspended sandbox(es): %+v", resumes)
	}

	reapedIDs := map[string]string{}
	for _, r := range report.Reaped {
		reapedIDs[r.SandboxID] = r.SleepTier
	}
	if reapedIDs[unownedHot.SandboxID] != sandboxdriver.SleepTierHot {
		t.Fatalf("expected unownedHot (%s) reaped at hot, got %+v", unownedHot.SandboxID, reapedIDs)
	}
	if reapedIDs[unownedCold.SandboxID] != sandboxdriver.SleepTierCold {
		t.Fatalf("expected unownedCold (%s) reaped at cold, got %+v", unownedCold.SandboxID, reapedIDs)
	}
	if _, ok := reapedIDs[ownedSbID]; ok {
		t.Fatalf("owned suspended sandbox %s was wrongly reaped", ownedSbID)
	}

	// Verify sandbox.list contains ONLY the owned suspended sandbox.
	list, err := s.prov.ListSandboxes(s.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	if len(list.Sandboxes) != 1 || list.Sandboxes[0].SandboxID != ownedSbID || list.Sandboxes[0].Status != sandboxdriver.StateSuspended {
		t.Fatalf("expected only owned suspended sandbox %s remaining, got %+v", ownedSbID, list.Sandboxes)
	}

	// Verify C6 sandbox.reaped_orphan events carry status=suspended and sleep_tier.
	evCount := 0
	for _, ev := range s.eventsOfType("sandbox.reaped_orphan") {
		if ev.Payload["status"] != sandboxdriver.StateSuspended {
			t.Fatalf("orphan event status = %v, want suspended", ev.Payload["status"])
		}
		if ev.Payload["sleep_tier"] == "" || ev.Payload["sleep_tier"] == nil {
			t.Fatalf("orphan event missing sleep_tier: %+v", ev.Payload)
		}
		evCount++
	}
	if evCount != 2 {
		t.Fatalf("sandbox.reaped_orphan event count = %d, want 2", evCount)
	}
}

// TestResumeEgressMismatchFailsClosed verifies proposal 6.2(b) and (c):
// immediately after every resume and BEFORE any turn runs, yoke performs the
// egress policy readback (PollStatusWithProfile) and fails closed with
// ErrEgressPolicyMismatch on mismatch, destroying the mismatched sandbox so
// credentials are revoked and zero turns execute on it.
func TestResumeEgressMismatchFailsClosed(t *testing.T) {
	reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
	m := newModeBSleepStack(t, "egress-resume", "--request-log", reqLog)
	sb1, _, _ := m.spawnAndTurn1(t)

	// Confirm pre-resume status passes egress readback cleanly.
	preEv, err := m.prov.PollStatusWithProfile(m.ctx, sb1, "anthropic-model")
	if err != nil || preEv.EffectiveEgress == nil || preEv.EffectiveEgress.Mismatch {
		t.Fatalf("pre-resume status should pass egress check, got ev=%+v err=%v", preEv, err)
	}

	// Inject post-resume egress drift: pre-resume status still passes, resume
	// mutates effective_policy_refs, and post-resume readback MUST catch it.
	m.injectFault(t, sb1, "egress_mismatch_after_resume")
	wm := len(readRequestLog(t, reqLog))

	det, err := m.ds.GetAgentDetail(m.agentID)
	if err != nil {
		t.Fatal(err)
	}
	_, ensureErr := m.orch.TestEnsureRemoteSandbox(m.ctx, det.Agent)
	if !errors.Is(ensureErr, orchestrator.ErrEgressPolicyMismatch) {
		t.Fatalf("TestEnsureRemoteSandbox after post-resume egress drift err = %v, want ErrEgressPolicyMismatch", ensureErr)
	}

	// Mismatched sandbox must NEVER be adopted into live remoteSandboxes.
	if got := m.orch.LiveRemoteSandboxID(m.agentID); got != "" {
		t.Fatalf("mismatched resumed sandbox adopted as live: %q", got)
	}

	// Proposal 6.2(c): mismatched sandbox MUST be destroyed to revoke credentials.
	list, err := m.prov.ListSandboxes(m.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	if len(list.Sandboxes) != 0 {
		t.Fatalf("mismatched resumed sandbox survived fail-closed wake: %+v", list.Sandboxes)
	}

	// Verify request log: resume ran, post-resume status ran, destroy ran,
	// and ZERO exec/fs/proc/pty RPCs ran on the mismatched sandbox!
	var sawResume, sawDestroy bool
	for _, r := range readRequestLog(t, reqLog)[wm:] {
		switch r.Method {
		case sandboxdriver.MethodSandboxResume:
			sawResume = true
		case sandboxdriver.MethodSandboxDestroy:
			sawDestroy = true
		case sandboxdriver.MethodSandboxStatus, sandboxdriver.MethodSandboxList:
			// allowed
		default:
			t.Fatalf("unexpected RPC %q sent on egress-mismatched sandbox after resume (params=%s)", r.Method, string(r.Params))
		}
	}
	if !sawResume || !sawDestroy {
		t.Fatalf("expected both sandbox.resume (%v) and sandbox.destroy (%v) in request log", sawResume, sawDestroy)
	}

	// Verify a fresh wake does NOT see sb1 and can never run a turn on sb1.
	envAfter, err := m.ds.GetAgentEnvironment(m.agentID)
	if err != nil {
		t.Fatal(err)
	}
	if envAfter.SandboxID != "" || envAfter.RemoteRef != "" {
		t.Fatalf("expected cleared binding after destroy on egress mismatch, got %+v", envAfter)
	}
	// Ensure no extra executor calls slipped through on sb1.
	if _, err := m.prov.Executor(sb1); err == nil {
		t.Fatalf("expected Executor(%s) to fail after destroy", sb1)
	}
	_ = executor.ExecReq{}
}

// TestShellExecSuspendedRPCAllowlist verifies proposal 6.2(a) across every
// raw-client RPC site in shell_exec.go: ExecRun, PTYOpen, PTYWrite, PTYResize,
// and PTYClose all check Provider.CheckRPCAllowed and refuse with
// remote.ErrSandboxSuspended (putting 0 forbidden RPCs on the wire) when the
// sandbox is suspended (even after a transient poll failure sets StateUnknown).
func TestShellExecSuspendedRPCAllowlist(t *testing.T) {
	s := newSleepStack(t, "shell-allowlist", sleepStackCfg{
		tiers: []string{"hot", "cold"},
	})

	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	if sb1 == "" {
		t.Fatalf("expected live remote sandbox after turn 1")
	}

	assertNoForbiddenShellRPCs := func(t *testing.T, label string, fromIdx int) {
		t.Helper()
		for _, r := range readRequestLog(t, s.reqLog)[fromIdx:] {
			switch r.Method {
			case sandboxdriver.MethodExecRun,
				sandboxdriver.MethodPTYOpen,
				sandboxdriver.MethodPTYWrite,
				sandboxdriver.MethodPTYResize,
				sandboxdriver.MethodPTYClose:
				t.Fatalf("%s: forbidden RPC %q sent on suspended sandbox (params=%s)", label, r.Method, string(r.Params))
			}
		}
	}

	// 1. ExecAgent (exec.run) refuses suspended sandbox before putting exec.run on the wire.
	var execGen string
	var execWM int
	s.orch.SetTestBeforeShellExecRPCHook(func(sandboxID, method string) {
		if method != sandboxdriver.MethodExecRun {
			return
		}
		resp, err := s.prov.SuspendSandboxTier(s.ctx, sandboxID, sandboxdriver.SleepTierHot)
		if err != nil {
			t.Errorf("SuspendSandboxTier before exec.run: %v", err)
			return
		}
		execGen = resp.FilesystemGenerationID
		// Also trigger a failed poll so cached state becomes unknown; sticky suspended must hold.
		cctx, ccancel := context.WithCancel(s.ctx)
		ccancel()
		_, _ = s.prov.PollStatus(cctx, sandboxID)
		execWM = len(readRequestLog(t, s.reqLog))
	})
	_, execErr := s.orch.ExecAgent(s.ctx, orchestrator.ExecAgentRequest{
		AgentID: s.agentID,
		Argv:    []string{"/bin/true"},
	})
	s.orch.SetTestBeforeShellExecRPCHook(nil)
	if !errors.Is(execErr, remote.ErrSandboxSuspended) {
		t.Fatalf("ExecAgent on suspended sandbox err = %v, want ErrSandboxSuspended", execErr)
	}
	assertNoForbiddenShellRPCs(t, "ExecAgent", execWM)

	// Resume cleanly so we can test OpenAgentShell next.
	if _, err := s.prov.ResumeSandboxVerified(s.ctx, sandboxdriver.ResumeSandboxReq{
		SandboxID:                      sb1,
		ExpectedFilesystemGenerationID: execGen,
	}); err != nil {
		t.Fatalf("ResumeSandboxVerified after ExecAgent test: %v", err)
	}

	// 2. OpenAgentShell (pty.open) refuses suspended sandbox before putting pty.open on the wire.
	var openGen string
	var openWM int
	s.orch.SetTestBeforeShellExecRPCHook(func(sandboxID, method string) {
		if method != sandboxdriver.MethodPTYOpen {
			return
		}
		resp, err := s.prov.SuspendSandboxTier(s.ctx, sandboxID, sandboxdriver.SleepTierHot)
		if err != nil {
			t.Errorf("SuspendSandboxTier before pty.open: %v", err)
			return
		}
		openGen = resp.FilesystemGenerationID
		openWM = len(readRequestLog(t, s.reqLog))
	})
	_, openErr := s.orch.OpenAgentShell(s.ctx, orchestrator.OpenShellRequest{
		AgentID: s.agentID,
		Argv:    []string{"/bin/sh"},
		Cols:    80,
		Rows:    24,
	}, orchestrator.ShellCallbacks{})
	s.orch.SetTestBeforeShellExecRPCHook(nil)
	if !errors.Is(openErr, remote.ErrSandboxSuspended) {
		t.Fatalf("OpenAgentShell on suspended sandbox err = %v, want ErrSandboxSuspended", openErr)
	}
	assertNoForbiddenShellRPCs(t, "OpenAgentShell", openWM)

	// Resume cleanly, open a real AgentShell, then suspend underneath it to test
	// PTYWrite, PTYResize, and PTYClose.
	if _, err := s.prov.ResumeSandboxVerified(s.ctx, sandboxdriver.ResumeSandboxReq{
		SandboxID:                      sb1,
		ExpectedFilesystemGenerationID: openGen,
	}); err != nil {
		t.Fatalf("ResumeSandboxVerified after OpenAgentShell test: %v", err)
	}

	sh, err := s.orch.OpenAgentShell(s.ctx, orchestrator.OpenShellRequest{
		AgentID: s.agentID,
		Argv:    []string{"/bin/sh"},
		Cols:    80,
		Rows:    24,
	}, orchestrator.ShellCallbacks{})
	if err != nil {
		t.Fatalf("OpenAgentShell(running): %v", err)
	}
	if err := sh.Write(s.ctx, []byte("true\n")); err != nil {
		t.Fatalf("baseline Write(running): %v", err)
	}

	if _, err := s.prov.SuspendSandboxTier(s.ctx, sb1, sandboxdriver.SleepTierHot); err != nil {
		t.Fatalf("SuspendSandboxTier(with open shell): %v", err)
	}
	ptyWM := len(readRequestLog(t, s.reqLog))

	if err := sh.Write(s.ctx, []byte("echo forbidden\n")); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("AgentShell.Write on suspended sandbox err = %v, want ErrSandboxSuspended", err)
	}
	if err := sh.Resize(s.ctx, 100, 30); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("AgentShell.Resize on suspended sandbox err = %v, want ErrSandboxSuspended", err)
	}
	// Close must unwind local state without sending pty.close on the wire.
	_, _, _ = sh.Close("test_suspended")
	select {
	case <-sh.Closed():
	case <-time.After(5 * time.Second):
		t.Fatalf("AgentShell did not close within 5s")
	}
	// Wait briefly for any async close snapshot goroutine to settle (it must also fail closed).
	waitForCondition(t, 5*time.Second, "async snapshot idle after shell close", func() bool {
		st, _ := s.orch.RemoteSnapshotStateAndChanged(s.agentID)
		return !st.InFlight
	})
	assertNoForbiddenShellRPCs(t, "AgentShell(Write/Resize/Close)", ptyWM)
}

// TestReconcileSuspendedOnDriverReconnect verifies proposal QS.5 on live driver
// reconnect (ProbeRemoteDriversOnce) without daemon restart:
//   - hot_mismatch: a hot-suspended sandbox whose driver dies and restarts on
//     the same --root (rewriting hot -> cold + new generation) is marked
//     sleep_fallback_reason = "mismatch" on reconnect with 0 sandbox.resume
//     RPCs; next wake takes rehydrate_fallback with reason mismatch and 0
//     sandbox.resume RPCs.
//   - cold_preserved: a cold-suspended sandbox whose driver dies and restarts
//     on the same --root keeps its active generation and sleep_fallback_reason
//     empty with 0 sandbox.resume RPCs; next wake takes clean cold_wake on the
//     same sandbox, preserving HOME and skipping setup.
func TestReconcileSuspendedOnDriverReconnect(t *testing.T) {
	t.Run("hot_mismatch", func(t *testing.T) {
		driverRoot := t.TempDir()
		s := newSleepStack(t, "reconnect-hot", sleepStackCfg{
			tiers:      []string{"hot"},
			driverArgs: []string{"--root", driverRoot},
		})

		p1 := s.turn(t, 1)
		sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
		if p1.home != 1 || p1.runs != 1 {
			t.Fatalf("turn 1 = %+v", p1)
		}
		envSleep := s.sleep(t)
		if envSleep.State != "suspended" || envSleep.SleepTier != "hot" {
			t.Fatalf("env after sleep = %+v", envSleep)
		}

		pid := s.prov.Client().PID()
		if pid <= 0 {
			t.Fatalf("expected live driver subprocess PID, got %d", pid)
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			t.Fatalf("FindProcess(%d): %v", pid, err)
		}
		if err := proc.Kill(); err != nil {
			t.Fatalf("kill driver pid %d: %v", pid, err)
		}
		waitForCondition(t, 15*time.Second, "driver marked unhealthy after kill", func() bool {
			return !s.prov.Healthy()
		})

		wm := len(readRequestLog(t, s.reqLog))
		rec, err := s.orch.ProbeRemoteDriversOnce(s.ctx)
		if err != nil || rec != 1 {
			t.Fatalf("ProbeRemoteDriversOnce = (%d, %v), want (1, nil)", rec, err)
		}
		if resumes := resumeRequestsFromLog(t, s.reqLog, wm); len(resumes) != 0 {
			t.Fatalf("reconnect reconcile resumed suspended sandbox: %+v", resumes)
		}

		envPost, err := s.ds.GetAgentEnvironment(s.agentID)
		if err != nil {
			t.Fatal(err)
		}
		if envPost.State != "suspended" || envPost.SleepFallbackReason != orchestrator.FallbackMismatch {
			t.Fatalf("env after reconnect reconcile = state:%q reason:%q, want suspended/%q",
				envPost.State, envPost.SleepFallbackReason, orchestrator.FallbackMismatch)
		}
		if _, err := s.ds.ActiveSleepGeneration(envSleep.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("active generation survived reconnect mismatch reconcile: err=%v", err)
		}

		// Next turn must take rehydrate_fallback with reason mismatch and 0 resume RPCs.
		p2 := s.turn(t, 2)
		sb2 := s.orch.LiveRemoteSandboxID(s.agentID)
		if sb2 == "" || sb2 == sb1 {
			t.Fatalf("expected fresh rehydrated sandbox after reconnect mismatch, got %q (old %q)", sb2, sb1)
		}
		if p2.ws != "step-1" {
			t.Fatalf("rehydrated workspace lost step-1: %+v", p2)
		}
		if resumes := resumeRequestsFromLog(t, s.reqLog, wm); len(resumes) != 0 {
			t.Fatalf("expected 0 resume RPCs on reconnect mismatch fallback, got %+v", resumes)
		}
		evs := s.wakeEvents()
		if len(evs) == 0 || evs[len(evs)-1]["wake_path"] != orchestrator.WakePathRehydrateFallback ||
			evs[len(evs)-1]["fallback_reason"] != orchestrator.FallbackMismatch {
			t.Fatalf("wake events = %+v, want rehydrate_fallback/%s", evs, orchestrator.FallbackMismatch)
		}
	})

	t.Run("cold_preserved", func(t *testing.T) {
		driverRoot := t.TempDir()
		s := newSleepStack(t, "reconnect-cold", sleepStackCfg{
			tiers:      []string{"cold"},
			driverArgs: []string{"--root", driverRoot},
		})

		p1 := s.turn(t, 1)
		sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
		if p1.home != 1 || p1.runs != 1 {
			t.Fatalf("turn 1 = %+v", p1)
		}
		envSleep := s.sleep(t)
		gen1 := s.activeGen(t, envSleep.ID)
		if envSleep.State != "suspended" || envSleep.SleepTier != "cold" {
			t.Fatalf("env after sleep = %+v", envSleep)
		}

		pid := s.prov.Client().PID()
		if pid <= 0 {
			t.Fatalf("expected live driver subprocess PID, got %d", pid)
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			t.Fatalf("FindProcess(%d): %v", pid, err)
		}
		if err := proc.Kill(); err != nil {
			t.Fatalf("kill driver pid %d: %v", pid, err)
		}
		waitForCondition(t, 15*time.Second, "driver marked unhealthy after kill", func() bool {
			return !s.prov.Healthy()
		})

		wm := len(readRequestLog(t, s.reqLog))
		rec, err := s.orch.ProbeRemoteDriversOnce(s.ctx)
		if err != nil || rec != 1 {
			t.Fatalf("ProbeRemoteDriversOnce = (%d, %v), want (1, nil)", rec, err)
		}
		if resumes := resumeRequestsFromLog(t, s.reqLog, wm); len(resumes) != 0 {
			t.Fatalf("reconnect reconcile resumed suspended sandbox: %+v", resumes)
		}

		envPost, err := s.ds.GetAgentEnvironment(s.agentID)
		if err != nil {
			t.Fatal(err)
		}
		if envPost.State != "suspended" || envPost.SleepFallbackReason != "" ||
			envPost.FilesystemGenerationID != gen1.GenerationID {
			t.Fatalf("reconnect reconcile altered valid cold suspended state: %+v", envPost)
		}
		if gAfter, err := s.ds.ActiveSleepGeneration(envSleep.ID); err != nil || gAfter.GenerationID != gen1.GenerationID {
			t.Fatalf("active generation lost across driver reconnect: %+v err=%v", gAfter, err)
		}

		p2 := s.turn(t, 2)
		if got := s.orch.LiveRemoteSandboxID(s.agentID); got != sb1 {
			t.Fatalf("cold wake after driver reconnect did not keep sandbox %q, got %q", sb1, got)
		}
		if p2.home != 2 || p2.runs != 1 || p2.ws != "step-1" {
			t.Fatalf("cold wake after driver reconnect lost state or re-ran setup: p1=%+v p2=%+v", p1, p2)
		}
		evs := s.wakeEvents()
		if len(evs) == 0 || evs[len(evs)-1]["wake_path"] != orchestrator.WakePathCold {
			t.Fatalf("wake events = %+v, want cold_wake", evs)
		}
	})
}

// TestResumeEgressOmittedReadbackFailsClosed kills mutant R-I:
// when env.EgressProfile is configured and post-resume sandbox.status succeeds
// with StateRunning but omits effective_egress (EffectiveEgress == nil),
// verifyPostResumeEgressTiered MUST fail closed with ErrEgressPolicyMismatch,
// destroy the resumed sandbox, and send 0 exec/fs/proc/pty RPCs on it.
func TestResumeEgressOmittedReadbackFailsClosed(t *testing.T) {
	reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
	m := newModeBSleepStack(t, "egress-omit", "--request-log", reqLog)
	sb1, _, _ := m.spawnAndTurn1(t)

	// Baseline pre-resume status includes valid effective_egress readback.
	preEv, err := m.prov.PollStatusWithProfile(m.ctx, sb1, "anthropic-model")
	if err != nil || preEv.EffectiveEgress == nil || preEv.EffectiveEgress.Mismatch {
		t.Fatalf("pre-resume status should include valid effective_egress, got ev=%+v err=%v", preEv, err)
	}

	// Inject omitted effective_egress readback on post-resume status.
	m.injectFault(t, sb1, "omit_egress_after_resume")
	wm := len(readRequestLog(t, reqLog))

	det, err := m.ds.GetAgentDetail(m.agentID)
	if err != nil {
		t.Fatal(err)
	}
	_, ensureErr := m.orch.TestEnsureRemoteSandbox(m.ctx, det.Agent)
	if !errors.Is(ensureErr, orchestrator.ErrEgressPolicyMismatch) {
		t.Fatalf("TestEnsureRemoteSandbox with omitted post-resume effective_egress err = %v, want ErrEgressPolicyMismatch", ensureErr)
	}

	if got := m.orch.LiveRemoteSandboxID(m.agentID); got != "" {
		t.Fatalf("omitted-egress resumed sandbox adopted as live: %q", got)
	}
	list, err := m.prov.ListSandboxes(m.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	if len(list.Sandboxes) != 0 {
		t.Fatalf("omitted-egress resumed sandbox survived fail-closed wake: %+v", list.Sandboxes)
	}

	var sawResume, sawStatus, sawDestroy bool
	for _, r := range readRequestLog(t, reqLog)[wm:] {
		switch r.Method {
		case sandboxdriver.MethodSandboxResume:
			sawResume = true
		case sandboxdriver.MethodSandboxStatus:
			sawStatus = true
		case sandboxdriver.MethodSandboxDestroy:
			sawDestroy = true
		case sandboxdriver.MethodSandboxList:
			// allowed
		default:
			t.Fatalf("unexpected RPC %q sent on sandbox with omitted post-resume effective_egress (params=%s)", r.Method, string(r.Params))
		}
	}
	if !sawResume || !sawStatus || !sawDestroy {
		t.Fatalf("expected resume(%v), status(%v), and destroy(%v) in request log", sawResume, sawStatus, sawDestroy)
	}
	envAfter, err := m.ds.GetAgentEnvironment(m.agentID)
	if err != nil {
		t.Fatal(err)
	}
	if envAfter.SandboxID != "" || envAfter.RemoteRef != "" {
		t.Fatalf("expected cleared binding after destroy on omitted effective_egress, got %+v", envAfter)
	}
}

// TestResumeEgressNonTieredMismatchFailsClosed kills mutant R-K:
// on a non-tiered remote driver (SleepTiers empty), verifyPostResumeEgressNonTiered
// MUST run immediately after ResumeSandbox on both the existing-live suspended
// path and the persisted/detached suspended path, failing closed with
// ErrEgressPolicyMismatch and marking the environment degraded.
func TestResumeEgressNonTieredMismatchFailsClosed(t *testing.T) {
	runCase := func(t *testing.T, name string, persistedDetached bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
		defer cancel()

		reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
		specTOML := specWithSections(name, `[execution.sandbox]
egress_profile = "restricted"
`)
		s := newSnapshotControlsStackOpts(t, name, specTOML, sleepProbe, true, snapshotStackOpts{
			DriverArgs: []string{
				"--isolation", "I3,I4",
				"--attestation-source", "driver_probe",
				"--request-log", reqLog,
				"--fault-resume-egress-mismatch",
			},
		})
		agentID := "agt_" + name
		if _, err := s.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID:            agentID,
			Name:          agentID,
			SpecRef:       name,
			WorkDir:       s.repo,
			EgressProfile: "restricted",
			Prompt:        "turn 1",
		}); err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		if err := s.orch.ReconcileOnce(ctx); err != nil {
			t.Fatalf("ReconcileOnce(turn 1): %v", err)
		}
		waitForCondition(t, 90*time.Second, "turn 1 completed", func() bool {
			det, err := s.ds.GetAgentDetail(agentID)
			return err == nil && det.Agent.State == store.AgentStateIdleWarm &&
				det.Environment != nil && det.Environment.LastSnapshotID != ""
		})

		sb1 := s.orch.LiveRemoteSandboxID(agentID)
		if sb1 == "" {
			t.Fatalf("expected live sandbox after turn 1")
		}
		if err := s.prov.SuspendSandbox(ctx, sb1); err != nil {
			t.Fatalf("SuspendSandbox(%s): %v", sb1, err)
		}

		// Confirm pre-resume status still passes egress readback cleanly.
		preEv, err := s.prov.PollStatusWithProfile(ctx, sb1, "restricted")
		if err != nil || preEv.EffectiveEgress == nil || preEv.EffectiveEgress.Mismatch {
			t.Fatalf("pre-resume status should pass egress check, got ev=%+v err=%v", preEv, err)
		}

		targetOrch := s.orch
		if persistedDetached {
			// Detach sandbox and start a fresh Orchestrator instance pointing at the same
			// DB, BundleStore, and Provider so ensureRemoteSandboxForTurn takes the
			// persisted/detached suspended resume path.
			s.prov.DetachSandbox(sb1)
			s.adv(15 * time.Minute)
			specIdx := initCommittedSpecIndex(t, map[string]string{name + ".toml": specTOML}, nil)
			baseCfg := config.Default()
			baseCfg.DataDir = filepath.Join(t.TempDir(), "data2")
			baseCfg.Model = "test-model"
			adp2, err := native.New(native.Config{
				Store: s.ds, Provider: &scriptedLLMProvider{fn: func(context.Context, int, provider.GenerateRequest) (provider.GenerateResult, error) {
					return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
				}}, BaseConfig: baseCfg, SessionsDir: filepath.Join(t.TempDir(), "sessions2"), Now: s.clock,
			})
			if err != nil {
				t.Fatalf("native.New(orch2): %v", err)
			}
			t.Cleanup(func() { _ = adp2.Close() })
			orch2, err := orchestrator.New(orchestrator.Config{
				Store:               s.ds,
				Driver:              orchestrator.NewLocalPlacementDriver(s.ds, t.TempDir(), adp2),
				BundleStore:         s.bs,
				SpecIndex:           specIdx,
				DefaultRemoteDriver: "cloud",
				RemoteIdleTimeout:   2 * time.Minute,
				MemoryRootDir:       filepath.Join(t.TempDir(), "mem2"),
				Leader:              orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: s.clock},
				RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: s.prov, MinIsolation: "I3"}},
				Now:                 s.clock,
			})
			if err != nil {
				t.Fatalf("orchestrator.New(orch2): %v", err)
			}
			t.Cleanup(func() { orch2.Stop() })
			if ok, err := orch2.Leader().TryAcquire(s.clock()); err != nil || !ok {
				t.Fatalf("orch2 TryAcquire: ok=%v err=%v", ok, err)
			}
			targetOrch = orch2
		}

		wm := len(readRequestLog(t, reqLog))
		det, err := s.ds.GetAgentDetail(agentID)
		if err != nil {
			t.Fatal(err)
		}
		_, ensureErr := targetOrch.TestEnsureRemoteSandbox(ctx, det.Agent)
		if !errors.Is(ensureErr, orchestrator.ErrEgressPolicyMismatch) {
			t.Fatalf("TestEnsureRemoteSandbox(non-tiered %s) err = %v, want ErrEgressPolicyMismatch", name, ensureErr)
		}

		envAfter, err := s.ds.GetAgentEnvironment(agentID)
		if err != nil {
			t.Fatal(err)
		}
		if envAfter.State != "degraded" {
			t.Fatalf("env state after non-tiered post-resume egress mismatch = %q, want degraded", envAfter.State)
		}
		if persistedDetached {
			if got := targetOrch.LiveRemoteSandboxID(agentID); got != "" {
				t.Fatalf("persisted non-tiered mismatched sandbox adopted as live: %q", got)
			}
		}

		var sawResume, sawStatusAfterResume bool
		for _, r := range readRequestLog(t, reqLog)[wm:] {
			switch r.Method {
			case sandboxdriver.MethodSandboxResume:
				sawResume = true
			case sandboxdriver.MethodSandboxStatus:
				if sawResume {
					sawStatusAfterResume = true
				}
			case sandboxdriver.MethodSandboxList:
				// allowed
			default:
				t.Fatalf("unexpected RPC %q sent on non-tiered egress-mismatched sandbox (params=%s)", r.Method, string(r.Params))
			}
		}
		if !sawResume || !sawStatusAfterResume {
			t.Fatalf("expected sandbox.resume (%v) followed by post-resume sandbox.status (%v)", sawResume, sawStatusAfterResume)
		}
	}

	t.Run("existing_live_suspended", func(t *testing.T) {
		runCase(t, "nontiered-egress-live", false)
	})
	t.Run("persisted_detached_suspended", func(t *testing.T) {
		runCase(t, "nontiered-egress-persisted", true)
	})
}
