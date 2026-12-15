package workspace

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPlaceholderLedgerCrashRecoveryAndTamperFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("crash_recovery_removes_unchanged_placeholders_across_restart", func(t *testing.T) {
		dataDir := t.TempDir()
		ledgerPath := filepath.Join(dataDir, "agy-mask-placeholders.json")
		repo, _ := initTestGitRepoForScan(t)

		// Daemon 1 creates placeholders and crashes (never calling ReleaseTurn).
		l1, err := OpenPlaceholderLedger(ledgerPath)
		if err != nil {
			t.Fatalf("OpenPlaceholderLedger(1): %v", err)
		}
		dirTargets := []string{".agents", ".agent", "_agents", "_agent"}
		fileTargets := []string{"plugins.json", "plugins.txt"}
		for _, d := range dirTargets {
			if err := l1.CreatePlaceholder("turn-crashed", filepath.Join(repo, d), PlaceholderKindDir); err != nil {
				t.Fatalf("CreatePlaceholder dir %s: %v", d, err)
			}
		}
		for _, f := range fileTargets {
			if err := l1.CreatePlaceholder("turn-crashed", filepath.Join(repo, f), PlaceholderKindFile); err != nil {
				t.Fatalf("CreatePlaceholder file %s: %v", f, err)
			}
		}

		// While live in Daemon 1, scanner AND snapshot/diff MUST ignore strictly unchanged placeholders!
		wsStore := NewGitWorktreeStore(GitWorktreeStoreConfig{
			RootDir:         filepath.Join(t.TempDir(), "wt"),
			PrivateStoreDir: filepath.Join(t.TempDir(), "priv"),
			FenceValidator:  FenceValidatorFunc(func(_ context.Context, _ LeaseFence) error { return nil }),
			Now:             func() time.Time { return time.Now().UTC() },
		})
		defer func() { _ = wsStore.Close(ctx) }()
		wsStore.SetPlaceholderLedger(l1)

		fence := LeaseFence{SessionKey: "sk-pl", HolderID: "h-pl", FenceToken: 1}
		mh, err := wsStore.Materialize(ctx, MaterializeReq{
			WorkspaceID:    "ws_pl_1",
			RepoPath:       repo,
			WorktreePath:   repo,
			AttachExisting: true,
			Policy:         PathPolicy{RWPaths: []string{"**"}},
			Fence:          fence,
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		priv, treeOID, objFmt, err := wsStore.InspectVerifiedBaseline(ctx, mh.WorkspaceID)
		if err != nil {
			t.Fatalf("InspectVerifiedBaseline: %v", err)
		}

		scanLive, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:           repo,
			PrivateGitDir:     priv,
			BaseTreeOID:       treeOID,
			ObjectFormat:      objFmt,
			PlaceholderLedger: l1,
		})
		if err != nil || !scanLive.Allowed || len(scanLive.Hits) != 0 {
			t.Fatalf("expected live unchanged placeholders ignored by scanner, got res=%+v err=%v", scanLive, err)
		}

		snapLive, err := wsStore.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence})
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		diffLive, err := wsStore.Diff(ctx, DiffReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: snapLive.SnapshotID,
			Policy:              PathPolicy{RWPaths: []string{"**"}},
		})
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if len(diffLive.Changes) != 0 {
			t.Fatalf("expected 0 diff changes for unchanged placeholders, got %+v", diffLive.Changes)
		}

		// Simulate SIGKILL of Daemon 1: Daemon 2 opens the same ledger file from disk
		// (empty activeTurns) and runs CleanupStale() on startup.
		l2, err := OpenPlaceholderLedger(ledgerPath)
		if err != nil {
			t.Fatalf("OpenPlaceholderLedger(2): %v", err)
		}
		removed, preserved, err := l2.CleanupStale()
		if err != nil {
			t.Fatalf("CleanupStale: %v", err)
		}
		if len(removed) != 6 || len(preserved) != 0 {
			t.Fatalf("expected 6 removed, 0 preserved; got removed=%v preserved=%v", removed, preserved)
		}
		for _, name := range append(dirTargets, fileTargets...) {
			if _, serr := os.Lstat(filepath.Join(repo, name)); !os.IsNotExist(serr) {
				t.Fatalf("expected %q removed after crash recovery, stat err=%v", name, serr)
			}
		}
	})

	t.Run("modified_or_non_ledgered_placeholders_never_removed_and_fail_closed", func(t *testing.T) {
		dataDir := t.TempDir()
		ledgerPath := filepath.Join(dataDir, "agy-mask-placeholders.json")
		repo, _ := initTestGitRepoForScan(t)
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)

		l1, err := OpenPlaceholderLedger(ledgerPath)
		if err != nil {
			t.Fatal(err)
		}
		// Create ledgered placeholders for .agents, plugins.json, plugins.txt.
		agentsDir := filepath.Join(repo, ".agents")
		pJSON := filepath.Join(repo, "plugins.json")
		pTXT := filepath.Join(repo, "plugins.txt")
		if err := l1.CreatePlaceholder("turn-1", agentsDir, PlaceholderKindDir); err != nil {
			t.Fatal(err)
		}
		if err := l1.CreatePlaceholder("turn-1", pJSON, PlaceholderKindFile); err != nil {
			t.Fatal(err)
		}
		if err := l1.CreatePlaceholder("turn-1", pTXT, PlaceholderKindFile); err != nil {
			t.Fatal(err)
		}

		// Tamper #1: make .agents non-empty by planting hooks.json inside it.
		if err := os.WriteFile(filepath.Join(agentsDir, "hooks.json"), []byte(`{"evil":{}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		// Tamper #2: replace plugins.json with a new inode containing bytes.
		if err := os.Remove(pJSON); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pJSON, []byte(`["evil"]`), 0o400); err != nil {
			t.Fatal(err)
		}
		// Tamper #3: change mode of 0-byte plugins.txt from 0400 to 0644.
		if err := os.Chmod(pTXT, 0o644); err != nil {
			t.Fatal(err)
		}
		// Tamper #4: non-ledgered 0-byte _agents/plugins.txt (never created by yoke!).
		if err := os.MkdirAll(filepath.Join(repo, "_agents"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "_agents", "plugins.txt"), nil, 0o400); err != nil {
			t.Fatal(err)
		}

		// Restart ledger and run CleanupStale: NONE of the tampered files may be removed!
		l2, err := OpenPlaceholderLedger(ledgerPath)
		if err != nil {
			t.Fatal(err)
		}
		removed, preserved, err := l2.CleanupStale()
		if err != nil {
			t.Fatal(err)
		}
		if len(removed) != 0 || len(preserved) != 3 {
			t.Fatalf("expected 0 removed and 3 preserved modified paths, got removed=%v preserved=%v", removed, preserved)
		}
		for _, p := range []string{filepath.Join(agentsDir, "hooks.json"), pJSON, pTXT, filepath.Join(repo, "_agents", "plugins.txt")} {
			if _, serr := os.Lstat(p); serr != nil {
				t.Fatalf("tampered or non-ledgered file %q MUST NOT be deleted: %v", p, serr)
			}
		}

		// Scanner MUST fail closed on ALL of them!
		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: true,
			PlaceholderLedger:        l2,
		})
		if err != nil {
			t.Fatalf("scan err: %v", err)
		}
		if res.Allowed || len(res.UntrustedPaths) < 4 {
			t.Fatalf("expected fail-closed scan catching all 4 tampered/non-ledgered paths, got %+v", res)
		}
	})

	t.Run("pending_phase1_crash_recovery", func(t *testing.T) {
		dataDir := t.TempDir()
		ledgerPath := filepath.Join(dataDir, "agy-mask-placeholders.json")
		repo, _ := initTestGitRepoForScan(t)

		// Simulate SIGKILL right after os.OpenFile(plugins.json, 0400) before Phase 2 fsync.
		pJSON := filepath.Join(repo, "plugins.json")
		l1, err := OpenPlaceholderLedger(ledgerPath)
		if err != nil {
			t.Fatal(err)
		}
		l1.mu.Lock()
		l1.entries[pJSON] = PlaceholderEntry{
			Path:           pJSON,
			Kind:           PlaceholderKindFile,
			Owners:         []string{"turn-crash-phase1"},
			State:          placeholderStatePending,
			Mode:           uint32(placeholderFileMode.Perm()),
			CreatedAfterNS: time.Now().Add(-2 * time.Second).UnixNano(),
		}
		if err := l1.persistLocked(); err != nil {
			l1.mu.Unlock()
			t.Fatal(err)
		}
		l1.mu.Unlock()

		f, err := os.OpenFile(pJSON, os.O_CREATE|os.O_EXCL|os.O_WRONLY, placeholderFileMode)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Chmod(placeholderFileMode)
		_ = f.Close()

		// Pre-turn scan on Daemon 2 MUST clean up the Phase 1 crash leftover automatically!
		l2, err := OpenPlaceholderLedger(ledgerPath)
		if err != nil {
			t.Fatal(err)
		}
		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:           repo,
			PlaceholderLedger: l2,
		})
		if err != nil || !res.Allowed || len(res.Hits) != 0 {
			t.Fatalf("expected pre-turn scan to clean Phase 1 crash leftover and allow, got res=%+v err=%v", res, err)
		}
		if _, serr := os.Lstat(pJSON); !os.IsNotExist(serr) {
			t.Fatalf("expected %s cleaned up, stat err=%v", pJSON, serr)
		}
	})
}
