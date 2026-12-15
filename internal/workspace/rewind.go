package workspace

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const (
	rewindStageDirPrefix        = ".yoke-rewind-stage-"
	rewindBackupDirPrefix       = ".yoke-rewind-backup-"
	rewindUnexpectedSubdir      = ".yoke-rewind-unexpected"
	rewindBackupCommittedMarker = ".yoke-rewind-committed"
)

func isReservedRewindTempPath(rel string) bool {
	p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "./")
	if p == "" {
		return false
	}
	top := p
	if idx := strings.IndexByte(p, '/'); idx >= 0 {
		top = p[:idx]
	}
	return strings.HasPrefix(top, rewindStageDirPrefix) || strings.HasPrefix(top, rewindBackupDirPrefix)
}

func sameFilesystem(a, b string) (bool, error) {
	ia, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	sa, okA := ia.Sys().(*syscall.Stat_t)
	sb, okB := ib.Sys().(*syscall.Stat_t)
	if !okA || !okB {
		return true, nil
	}
	return sa.Dev == sb.Dev, nil
}

type rewindTestHooks struct {
	failMaterialize        func(dir string) error
	failBackupRename       func(index int, src, dst string) error
	failSwapRename         func(index int, src, dst string) error
	failRestoreRename      func(index int, src, dst string) error
	afterSwapBeforeVerify  func(worktreePath string)
	mutantWipeBeforeMat    bool
	mutantCleanOnBackupErr bool
}

// rewindHooksByStore keeps per-store test-only fault/mutant hooks without altering
// GitWorktreeStore's struct layout (which is pinned by AST red-team guard tests).
var rewindHooksByStore sync.Map // map[*GitWorktreeStore]*rewindTestHooks

func (s *GitWorktreeStore) setRewindTestHooks(h *rewindTestHooks) {
	if h == nil {
		rewindHooksByStore.Delete(s)
		return
	}
	rewindHooksByStore.Store(s, h)
}

func (s *GitWorktreeStore) getRewindTestHooks() rewindTestHooks {
	v, ok := rewindHooksByStore.Load(s)
	if !ok || v == nil {
		return rewindTestHooks{}
	}
	return *v.(*rewindTestHooks)
}

// HasWorkspace reports whether workspaceID is currently registered in this store.
func (s *GitWorktreeStore) HasWorkspace(workspaceID string) bool {
	_, err := s.getWorkspace(workspaceID)
	return err == nil
}

// BaselineInfo returns the immutable baseline commit OID recorded when workspaceID
// was materialized (empty if the repository had no HEAD commit at materialize time).
func (s *GitWorktreeStore) BaselineInfo(workspaceID string) (baseCommitOID string, ok bool) {
	ws, err := s.getWorkspace(strings.TrimSpace(workspaceID))
	if err != nil {
		return "", false
	}
	rec, err := s.getSnapshot(ws.id, ws.baseSnapshotID)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(rec.meta.CommitOID), true
}

// InspectVerifiedBaseline cryptographically verifies the baseline snapshot recorded
// when workspaceID was materialized and returns its Zone 1 private bare git dir,
// baseline tree OID, and object format ("sha1" or "sha256").
func (s *GitWorktreeStore) InspectVerifiedBaseline(ctx context.Context, workspaceID string) (privateGitDir, baseTreeOID, objectFormat string, err error) {
	ws, err := s.getWorkspace(strings.TrimSpace(workspaceID))
	if err != nil {
		return "", "", "", err
	}
	priv, treeOID, objFmt, _, err := s.InspectVerifiedSnapshot(ctx, ws.id, ws.baseSnapshotID)
	if err != nil {
		return "", "", "", err
	}
	return priv, treeOID, objFmt, nil
}

// InspectVerifiedSnapshot cryptographically verifies snapshotID in workspaceID and returns
// its Zone 1 private bare git dir, tree OID, object format, and commit OID.
func (s *GitWorktreeStore) InspectVerifiedSnapshot(ctx context.Context, workspaceID, snapshotID string) (privateGitDir, treeOID, objectFormat, commitOID string, err error) {
	if err = s.VerifySnapshot(ctx, workspaceID, snapshotID); err != nil {
		return "", "", "", "", err
	}
	ws, err := s.getWorkspace(strings.TrimSpace(workspaceID))
	if err != nil {
		return "", "", "", "", err
	}
	rec, err := s.getSnapshot(strings.TrimSpace(workspaceID), strings.TrimSpace(snapshotID))
	if err != nil {
		return "", "", "", "", err
	}
	return ws.privateGitDir, strings.TrimSpace(rec.meta.TreeOID), ws.objectFormat, strings.TrimSpace(rec.meta.CommitOID), nil
}

// VerifySnapshot cryptographically verifies that snapshotID exists in workspaceID's
// Zone 1 private bare git store and that its tree and every reachable object are readable.
func (s *GitWorktreeStore) VerifySnapshot(ctx context.Context, workspaceID, snapshotID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	wsID := strings.TrimSpace(workspaceID)
	snapID := strings.TrimSpace(snapshotID)
	if wsID == "" || snapID == "" {
		return fmt.Errorf("%w: workspace_id and snapshot_id are required", ErrSnapshotNotFound)
	}
	ws, err := s.getWorkspace(wsID)
	if err != nil {
		return err
	}
	rec, err := s.getSnapshot(wsID, snapID)
	if err != nil {
		return err
	}
	treeOID := strings.TrimSpace(rec.meta.TreeOID)
	if treeOID == "" {
		return fmt.Errorf("%w: snapshot %q has empty tree_oid", ErrSnapshotNotFound, snapID)
	}
	if strings.TrimSpace(ws.privateGitDir) == "" {
		return fmt.Errorf("%w: workspace %q missing private git store", ErrSnapshotNotFound, wsID)
	}
	if info, serr := os.Stat(ws.privateGitDir); serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			return fmt.Errorf("%w: private git store %q missing", ErrSnapshotNotFound, ws.privateGitDir)
		}
		return fmt.Errorf("stat private git store %q: %w", ws.privateGitDir, serr)
	} else if !info.IsDir() {
		return fmt.Errorf("%w: private git store %q is not a directory", ErrSnapshotNotFound, ws.privateGitDir)
	}
	if err := verifyStoreObjectFormat(ctx, ws.privateGitDir, ws.objectFormat, false); err != nil {
		return err
	}
	if !isValidHexOID(treeOID, ws.objectFormat) {
		return fmt.Errorf("%w: snapshot %q tree_oid %q invalid for format %q",
			ErrObjectFormatMismatch, snapID, treeOID, ws.objectFormat)
	}

	gitEnv := []string{"GIT_DIR=" + ws.privateGitDir}
	if _, err := s.runGit(ctx, "", gitEnv, nil, "cat-file", "-e", treeOID+"^{tree}"); err != nil {
		return fmt.Errorf("%w: snapshot tree object %s missing or invalid: %v", ErrSnapshotNotFound, treeOID, err)
	}

	// Verify every blob/subtree referenced by treeOID exists and is readable in ws.privateGitDir.
	objListOut, err := s.runGit(ctx, "", gitEnv, nil, "rev-list", "--objects", "--no-object-names", treeOID)
	if err != nil {
		return fmt.Errorf("%w: enumerate reachable objects for snapshot %q: %v", ErrSnapshotNotFound, snapID, err)
	}
	if strings.TrimSpace(string(objListOut)) == "" {
		return fmt.Errorf("%w: snapshot %q resolved to zero git objects", ErrSnapshotNotFound, snapID)
	}
	checkOut, err := s.runGit(ctx, "", gitEnv, objListOut, "cat-file", "--batch-check=%(objectname) %(objecttype)")
	if err != nil {
		return fmt.Errorf("%w: verify snapshot %q objects: %v", ErrSnapshotNotFound, snapID, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(checkOut)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return fmt.Errorf("%w: malformed cat-file verification line %q for snapshot %q", ErrSnapshotNotFound, line, snapID)
		}
		switch fields[1] {
		case "commit", "tree", "blob", "tag":
		default:
			return fmt.Errorf("%w: snapshot %q missing or corrupt git object (%s)", ErrSnapshotNotFound, snapID, line)
		}
	}
	return nil
}

// Rewind restores a local workspace's working tree in place to a previously captured,
// cryptographically verified snapshot in Zone 1's private object store without executing
// any git smudge/process filters and without touching `.git`, ignored internal dirs, or
// backslash-containing paths.
//
// Safety (S3): Materializes and cryptographically verifies the target tree inside a sibling
// staging directory BEFORE touching the live checkout, then moves live files to a sibling
// backup directory before swapping the staged tree in. Any failure leaves the original
// checkout intact (or restores it from backup / RollbackSnapshotID).
func (s *GitWorktreeStore) Rewind(ctx context.Context, req RewindReq) (Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	ws, err := s.getWorkspace(req.WorkspaceID)
	if err != nil {
		return Snapshot{}, err
	}
	if err := s.validateFence(ctx, ws, req.Fence, true); err != nil {
		return Snapshot{}, err
	}
	targetID := strings.TrimSpace(req.CheckpointID)
	if targetID == "" {
		return Snapshot{}, fmt.Errorf("%w: checkpoint_id is required", ErrInvalidRequest)
	}
	if err := s.VerifySnapshot(ctx, ws.id, targetID); err != nil {
		return Snapshot{}, err
	}
	target, err := s.getSnapshot(ws.id, targetID)
	if err != nil {
		return Snapshot{}, err
	}

	ws.exportMu.Lock()
	defer ws.exportMu.Unlock()

	entries, err := validateGitTreeFromGitDir(ctx, ws.privateGitDir, target.meta.TreeOID)
	if err != nil {
		return Snapshot{}, err
	}

	hooks := s.getRewindTestHooks()

	// Test-only mutant (S3): wipes live checkout BEFORE materializing, with no rollback.
	if hooks.mutantWipeBeforeMat {
		if err := cleanWorktreeForRewind(ws.worktreePath, ws.ignoreInternalDirs); err != nil {
			return Snapshot{}, fmt.Errorf("clean worktree before rewind: %w", err)
		}
		if err := materializeValidatedTreeFromGitDir(ctx, ws.privateGitDir, ws.worktreePath, entries, hooks.failMaterialize); err != nil {
			return Snapshot{}, fmt.Errorf("materialize rewind snapshot %q: %w", targetID, err)
		}
		restored, err := captureWorkingTree(ctx, ws.worktreePath, ws.privateGitDir, ws.objectFormat, ws.ignoreInternalDirs, false)
		if err != nil {
			return Snapshot{}, fmt.Errorf("verify rewound working tree: %w", err)
		}
		if restored.treeOID != target.meta.TreeOID {
			return Snapshot{}, fmt.Errorf("%w: rewound tree OID %s does not match target %s",
				ErrUnsafeRestore, restored.treeOID, target.meta.TreeOID)
		}
		s.mu.Lock()
		ws.latestSnapshotID = target.meta.SnapshotID
		s.mu.Unlock()
		return target.meta, nil
	}

	// Step 1: Materialize and verify the target snapshot inside a reserved ignored temp
	// directory on the worktree's own filesystem BEFORE modifying live files. Any failure
	// here leaves the checkout 100% untouched.
	stageDir, err := os.MkdirTemp(ws.worktreePath, rewindStageDirPrefix+"*")
	if err != nil {
		return Snapshot{}, fmt.Errorf("create rewind staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()
	if sameFS, serr := sameFilesystem(ws.worktreePath, stageDir); serr != nil {
		return Snapshot{}, fmt.Errorf("stat rewind staging dir filesystem: %w", serr)
	} else if !sameFS {
		return Snapshot{}, fmt.Errorf("%w: rewind staging dir %q is not on worktree filesystem", ErrUnsafeRestore, stageDir)
	}

	if err := materializeValidatedTreeFromGitDir(ctx, ws.privateGitDir, stageDir, entries, hooks.failMaterialize); err != nil {
		return Snapshot{}, fmt.Errorf("materialize rewind snapshot %q: %w", targetID, err)
	}
	staged, err := captureWorkingTree(ctx, stageDir, ws.privateGitDir, ws.objectFormat, nil, false)
	if err != nil {
		return Snapshot{}, fmt.Errorf("verify staged rewind snapshot %q: %w", targetID, err)
	}
	if staged.treeOID != target.meta.TreeOID {
		return Snapshot{}, fmt.Errorf("%w: staged rewind tree OID %s does not match target %s",
			ErrUnsafeRestore, staged.treeOID, target.meta.TreeOID)
	}

	// Step 2: Move live working tree contents into a reserved backup directory on the
	// worktree's own filesystem, then swap the verified staged tree into ws.worktreePath.
	// Keep backupDir on disk unless either the rewind OR the rollback is verified!
	backupDir, err := os.MkdirTemp(ws.worktreePath, rewindBackupDirPrefix+"*")
	if err != nil {
		return Snapshot{}, fmt.Errorf("create rewind backup dir: %w", err)
	}
	keepBackup := true
	defer func() {
		if !keepBackup {
			_ = os.RemoveAll(backupDir)
		}
	}()
	if sameFS, serr := sameFilesystem(ws.worktreePath, backupDir); serr != nil {
		keepBackup = false
		return Snapshot{}, fmt.Errorf("stat rewind backup dir filesystem: %w", serr)
	} else if !sameFS {
		keepBackup = false
		return Snapshot{}, fmt.Errorf("%w: rewind backup dir %q is not on worktree filesystem", ErrUnsafeRestore, backupDir)
	}

	// Phase 2A: Move live checkout files into backupDir.
	// BA fix: if backup fails partway, NEVER run cleanWorktreeForRewind over untouched files;
	// move back ONLY the files that were actually moved into backupDir.
	backedUpFiles, prunedDirs, err := moveWorktreeFilesToBackup(ws.worktreePath, backupDir, ws.ignoreInternalDirs, hooks.failBackupRename)
	if err != nil {
		backupErr := fmt.Errorf("backup worktree before rewind: %w", err)
		if hooks.mutantCleanOnBackupErr {
			// Test-only BA mutant: reproduces the old buggy cleanWorktreeForRewind on partial backup failure!
			_ = cleanWorktreeForRewind(ws.worktreePath, ws.ignoreInternalDirs)
			_, _, _ = moveStagedTreeIntoWorktree(backupDir, ws.worktreePath, nil)
			keepBackup = false
			return Snapshot{}, backupErr
		}
		if rerr := restoreMovedFilesFromBackup(backupDir, ws.worktreePath, backedUpFiles, nil, hooks.failRestoreRename); rerr != nil {
			// Restore NOT verified: keep backupDir intact and name its path in the error.
			return Snapshot{}, formatUnverifiedRestoreError(backupErr, rerr, backupDir, req.RollbackSnapshotID)
		}
		if verr := verifyRestoreFromBackup(backupDir, ws.worktreePath, backedUpFiles); verr != nil {
			return Snapshot{}, formatUnverifiedRestoreError(backupErr, verr, backupDir, req.RollbackSnapshotID)
		}
		keepBackup = false
		return Snapshot{}, backupErr
	}

	// restoreFromCompleteBackup runs ONLY after Phase 2A moved all live files into backupDir.
	// It unwinds ONLY the swapped staged entries; if post-swap verify failed (preserveUnexpected),
	// any unexpected/concurrently-created files in ws.worktreePath are MOVED into
	// backupDir/unexpected/ rather than deleted (R3-S1) so user edits are never lost.
	// Moves every backed-up file back and removes backupDir ONLY if 0 files remain inside it.
	restoreFromCompleteBackup := func(swapErr error, swappedFiles, createdDirs []string, preserveUnexpected bool) error {
		var rbErrs []string
		if uerr := unwindSwappedEntries(ws.worktreePath, swappedFiles, createdDirs); uerr != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("unwind swapped files: %v", uerr))
		}
		var unexpectedFiles []string
		if preserveUnexpected {
			unexpectedDir := filepath.Join(backupDir, rewindUnexpectedSubdir)
			var merr error
			unexpectedFiles, merr = moveUnexpectedFilesToBackup(ws.worktreePath, unexpectedDir, ws.ignoreInternalDirs)
			if merr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("preserve unexpected files in %s: %v", unexpectedDir, merr))
			}
		}
		if rerr := restoreMovedFilesFromBackup(backupDir, ws.worktreePath, backedUpFiles, prunedDirs, hooks.failRestoreRename); rerr != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("restore backup dir: %v", rerr))
		}
		if len(rbErrs) == 0 {
			for _, relFS := range backedUpFiles {
				if _, lerr := os.Lstat(filepath.Join(ws.worktreePath, relFS)); lerr != nil {
					rbErrs = append(rbErrs, fmt.Sprintf("verify restored path %q: %v", relFS, lerr))
					break
				}
			}
		}
		if len(unexpectedFiles) > 0 {
			// R3-S1: Preserve backupDir containing the unexpected user files and report its exact path!
			unexpectedDir := filepath.Join(backupDir, rewindUnexpectedSubdir)
			if len(rbErrs) > 0 {
				rbErrs = append(rbErrs, fmt.Sprintf("%d unexpected file(s) preserved in %s (first: %s)", len(unexpectedFiles), unexpectedDir, unexpectedFiles[0]))
				return formatUnverifiedRestoreError(swapErr, errors.New(strings.Join(rbErrs, "; ")), backupDir, req.RollbackSnapshotID)
			}
			return fmt.Errorf(
				"rewind failed (%w); original checkout restored, and %d unexpected file(s) created during rewind were preserved in %s (first: %s)",
				swapErr, len(unexpectedFiles), unexpectedDir, unexpectedFiles[0],
			)
		}
		if len(rbErrs) == 0 {
			if verr := verifyBackupDirEmpty(backupDir); verr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("verify backup restore: %v", verr))
			}
		}
		if len(rbErrs) > 0 {
			// Restore NOT verified: keep backupDir intact and name its path in the error.
			return formatUnverifiedRestoreError(swapErr, errors.New(strings.Join(rbErrs, "; ")), backupDir, req.RollbackSnapshotID)
		}
		keepBackup = false
		return swapErr
	}

	// Phase 2B: Swap the verified staged tree into ws.worktreePath.
	swappedFiles, createdDirs, err := moveStagedTreeIntoWorktree(stageDir, ws.worktreePath, hooks.failSwapRename)
	if err != nil {
		return Snapshot{}, restoreFromCompleteBackup(
			fmt.Errorf("swap staged rewind snapshot %q into worktree: %w", targetID, err),
			swappedFiles, createdDirs, false,
		)
	}

	if hooks.afterSwapBeforeVerify != nil {
		hooks.afterSwapBeforeVerify(ws.worktreePath)
	}

	// Verify restored working tree matches target snapshot OID byte-for-byte.
	restored, err := captureWorkingTree(ctx, ws.worktreePath, ws.privateGitDir, ws.objectFormat, ws.ignoreInternalDirs, false)
	if err != nil {
		return Snapshot{}, restoreFromCompleteBackup(
			fmt.Errorf("verify rewound working tree: %w", err),
			swappedFiles, createdDirs, true,
		)
	}
	if restored.treeOID != target.meta.TreeOID {
		return Snapshot{}, restoreFromCompleteBackup(
			fmt.Errorf("%w: rewound tree OID %s does not match target %s", ErrUnsafeRestore, restored.treeOID, target.meta.TreeOID),
			swappedFiles, createdDirs, true,
		)
	}

	// N1: Mark backupDir committed BEFORE allowing removal so a crash between verify and
	// RemoveAll causes startup recovery to remove (not restore) the pre-rewind backup.
	_ = os.WriteFile(filepath.Join(backupDir, rewindBackupCommittedMarker), []byte("committed\n"), 0o600)
	keepBackup = false
	s.mu.Lock()
	ws.latestSnapshotID = target.meta.SnapshotID
	s.mu.Unlock()
	if s.persistsSnapshots() {
		if merr := s.saveWorkspaceManifest(ws.id); merr != nil {
			return Snapshot{}, fmt.Errorf("persist workspace manifest after rewind: %w", merr)
		}
	}

	return target.meta, nil
}

func validateGitTreeFromGitDir(ctx context.Context, gitDir, treeOID string) ([]treeCheckoutEntry, error) {
	gitEnv := []string{"GIT_DIR=" + gitDir}
	if _, err := runGit(ctx, "", gitEnv, nil, "rev-parse", "--verify", treeOID+"^{tree}"); err != nil {
		return nil, fmt.Errorf("%w: tree %q in private store: %v", ErrSnapshotNotFound, treeOID, err)
	}
	out, err := runGit(ctx, "", gitEnv, nil, "ls-tree", "-r", "-z", treeOID)
	if err != nil {
		return nil, fmt.Errorf("inspect snapshot tree %q: %w", treeOID, err)
	}
	if len(out) == 0 {
		return nil, nil
	}

	type symCheck struct {
		path   string
		target string
	}
	symlinks := make(map[string]string)
	var symList []symCheck
	var entries []treeCheckoutEntry

	records := bytes.Split(out, []byte{0})
	for _, rec := range records {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			return nil, fmt.Errorf("%w: malformed ls-tree record", ErrUnsafeRestore)
		}
		meta := strings.Fields(string(rec[:tab]))
		entryPath := string(rec[tab+1:])
		if len(meta) < 3 {
			return nil, fmt.Errorf("%w: malformed ls-tree metadata", ErrUnsafeRestore)
		}
		mode, kind, oid := meta[0], meta[1], meta[2]
		normPath, nerr := NormalizeRelPath(entryPath)
		if nerr != nil {
			return nil, fmt.Errorf("%w: unsafe path %q in snapshot tree %q: %v", ErrUnsafeRestore, entryPath, treeOID, nerr)
		}
		if IsGitInternalPath(normPath) {
			return nil, fmt.Errorf("%w: snapshot tree %q contains forbidden .git path %q", ErrUnsafeRestore, treeOID, normPath)
		}
		switch mode {
		case "100644", "100755", "120000", "160000":
		default:
			return nil, fmt.Errorf("%w: unsupported git entry mode %q at %q", ErrUnsafeRestore, mode, normPath)
		}
		entries = append(entries, treeCheckoutEntry{
			mode: mode,
			kind: kind,
			oid:  oid,
			path: normPath,
		})
		if mode == "120000" {
			tgtBytes, cerr := runGit(ctx, "", gitEnv, nil, "cat-file", "blob", oid)
			if cerr != nil {
				return nil, fmt.Errorf("%w: read symlink %q in snapshot tree: %v", ErrUnsafeRestore, normPath, cerr)
			}
			tgt := string(tgtBytes)
			symlinks[normPath] = tgt
			symList = append(symList, symCheck{path: normPath, target: tgt})
		}
	}

	emptyPolicy := PathPolicy{}
	for _, sc := range symList {
		if _, action, resolved, blocked := emptyPolicy.ClassifySymlinkTarget(sc.path, sc.target, "", "", symlinks); blocked {
			return nil, fmt.Errorf("%w: symlink %q -> %q in snapshot tree (%s -> %q)", ErrUnsafeRestore, sc.path, sc.target, action, resolved)
		}
	}
	return entries, nil
}

func materializeValidatedTreeFromGitDir(
	ctx context.Context,
	gitDir, worktreePath string,
	entries []treeCheckoutEntry,
	failHook func(dir string) error,
) error {
	if failHook != nil {
		if err := failHook(worktreePath); err != nil {
			return err
		}
	}
	if len(entries) == 0 {
		return nil
	}
	wsRoot, err := os.OpenRoot(worktreePath)
	if err != nil {
		return fmt.Errorf("open worktree root %q: %w", worktreePath, err)
	}
	defer func() { _ = wsRoot.Close() }()

	var blobEntries []treeCheckoutEntry
	var gitlinkEntries []treeCheckoutEntry
	for _, ent := range entries {
		if ent.mode == "160000" || ent.kind == "commit" {
			gitlinkEntries = append(gitlinkEntries, ent)
		} else {
			blobEntries = append(blobEntries, ent)
		}
	}
	for _, gl := range gitlinkEntries {
		if err := wsRoot.MkdirAll(gl.path, 0o755); err != nil {
			return fmt.Errorf("mkdir gitlink placeholder %q: %w", gl.path, err)
		}
	}
	if len(blobEntries) == 0 {
		return nil
	}

	var stdinBuf bytes.Buffer
	for _, ent := range blobEntries {
		stdinBuf.WriteString(ent.oid)
		stdinBuf.WriteByte('\n')
	}
	gitEnv := []string{"GIT_DIR=" + gitDir}
	batchOut, err := runGit(ctx, "", gitEnv, stdinBuf.Bytes(), "cat-file", "--batch")
	if err != nil {
		return fmt.Errorf("cat-file --batch: %w", err)
	}

	br := bufio.NewReader(bytes.NewReader(batchOut))
	for _, ent := range blobEntries {
		headerLine, rerr := br.ReadString('\n')
		if rerr != nil {
			return fmt.Errorf("read cat-file header for %q: %w", ent.path, rerr)
		}
		headerFields := strings.Fields(strings.TrimRight(headerLine, "\r\n"))
		if len(headerFields) != 3 || headerFields[1] != "blob" {
			return fmt.Errorf("unexpected cat-file header %q for %q", strings.TrimSpace(headerLine), ent.path)
		}
		size, serr := strconv.ParseInt(headerFields[2], 10, 64)
		if serr != nil || size < 0 {
			return fmt.Errorf("invalid blob size %q for %q", headerFields[2], ent.path)
		}
		data := make([]byte, size)
		if _, rerr := io.ReadFull(br, data); rerr != nil {
			return fmt.Errorf("read blob payload for %q: %w", ent.path, rerr)
		}
		if nl, rerr := br.ReadByte(); rerr != nil || nl != '\n' {
			return fmt.Errorf("expected trailing newline after blob %q", ent.path)
		}

		if dir := path.Dir(ent.path); dir != "." && dir != "" {
			if merr := wsRoot.MkdirAll(dir, 0o755); merr != nil {
				return fmt.Errorf("mkdir parent %q: %w", dir, merr)
			}
		}
		if ent.mode == "120000" {
			if lerr := wsRoot.Symlink(string(data), ent.path); lerr != nil {
				return fmt.Errorf("create symlink %q: %w", ent.path, lerr)
			}
			continue
		}
		perm := fs.FileMode(0o644)
		if ent.mode == "100755" {
			perm = 0o755
		}
		f, oerr := wsRoot.OpenFile(ent.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if oerr != nil {
			return fmt.Errorf("create file %q: %w", ent.path, oerr)
		}
		if _, werr := f.Write(data); werr != nil {
			_ = f.Close()
			return fmt.Errorf("write file %q: %w", ent.path, werr)
		}
		if cerr := f.Chmod(perm); cerr != nil {
			_ = f.Close()
			return fmt.Errorf("chmod file %q: %w", ent.path, cerr)
		}
		if cerr := f.Close(); cerr != nil {
			return fmt.Errorf("close file %q: %w", ent.path, cerr)
		}
	}
	return nil
}

// cleanWorktreeForRewind removes all files, symlinks, and empty directories inside
// worktreePath while strictly preserving `.git`, configured ignoreDirs, and paths
// containing backslashes (N1: backslash paths are not captured in snapshots).
func cleanWorktreeForRewind(worktreePath string, ignoreDirs []string) error {
	var filesToRemove []string
	var dirsToCheck []string

	err := filepath.WalkDir(worktreePath, func(full string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if full == worktreePath {
			return nil
		}
		relFS, rerr := filepath.Rel(worktreePath, full)
		if rerr != nil {
			return rerr
		}
		rel := filepath.ToSlash(relFS)
		if strings.Contains(rel, "\\") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if rel == ".git" || IsGitInternalPath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if shouldIgnoreInternalDir(rel, ignoreDirs) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			dirsToCheck = append(dirsToCheck, full)
			return nil
		}
		filesToRemove = append(filesToRemove, full)
		return nil
	})
	if err != nil {
		return err
	}
	for _, f := range filesToRemove {
		if rerr := os.Remove(f); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
	}
	// Remove directories bottom-up (deepest first); non-empty dirs containing ignored internal dirs stay intact.
	sort.Slice(dirsToCheck, func(i, j int) bool {
		return len(dirsToCheck[i]) > len(dirsToCheck[j])
	})
	for _, d := range dirsToCheck {
		_ = os.Remove(d)
	}
	return nil
}

// moveWorktreeFilesToBackup moves all non-`.git`, non-ignored, non-backslash files/symlinks
// from worktreePath into backupDir (preserving relative paths), returning the exact list of
// files moved and emptied directories pruned so any failure can unwind without ever touching
// files that were not moved.
func moveWorktreeFilesToBackup(
	worktreePath, backupDir string,
	ignoreDirs []string,
	failRename func(index int, src, dst string) error,
) (movedFiles []string, prunedDirs []string, err error) {
	var filesToMove []string
	var dirsToCheck []string

	err = filepath.WalkDir(worktreePath, func(full string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if full == worktreePath {
			return nil
		}
		relFS, rerr := filepath.Rel(worktreePath, full)
		if rerr != nil {
			return rerr
		}
		rel := filepath.ToSlash(relFS)
		if strings.Contains(rel, "\\") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if rel == ".git" || IsGitInternalPath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if shouldIgnoreInternalDir(rel, ignoreDirs) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			dirsToCheck = append(dirsToCheck, relFS)
			return nil
		}
		filesToMove = append(filesToMove, relFS)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	movedFiles = make([]string, 0, len(filesToMove))
	for i, relFS := range filesToMove {
		src := filepath.Join(worktreePath, relFS)
		dst := filepath.Join(backupDir, relFS)
		if merr := os.MkdirAll(filepath.Dir(dst), 0o755); merr != nil {
			return movedFiles, nil, merr
		}
		if failRename != nil {
			if ferr := failRename(i, src, dst); ferr != nil {
				return movedFiles, nil, ferr
			}
		}
		if rerr := os.Rename(src, dst); rerr != nil {
			return movedFiles, nil, rerr
		}
		movedFiles = append(movedFiles, relFS)
	}
	sort.Slice(dirsToCheck, func(i, j int) bool {
		return len(dirsToCheck[i]) > len(dirsToCheck[j])
	})
	for _, relDir := range dirsToCheck {
		if os.Remove(filepath.Join(worktreePath, relDir)) == nil {
			prunedDirs = append(prunedDirs, relDir)
		}
	}
	return movedFiles, prunedDirs, nil
}

// moveStagedTreeIntoWorktree moves every file, symlink, and empty placeholder directory from
// srcRoot into dstRoot using same-filesystem atomic os.Rename, tracking every file moved and
// every directory newly created so a partial failure can be cleanly unwound.
func moveStagedTreeIntoWorktree(
	srcRoot, dstRoot string,
	failRename func(index int, src, dst string) error,
) (movedFiles []string, createdDirs []string, err error) {
	var filesToMove []string
	var dirsToEnsure []string
	err = filepath.WalkDir(srcRoot, func(full string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if full == srcRoot {
			return nil
		}
		relFS, rerr := filepath.Rel(srcRoot, full)
		if rerr != nil {
			return rerr
		}
		if d.IsDir() {
			dirsToEnsure = append(dirsToEnsure, relFS)
			return nil
		}
		filesToMove = append(filesToMove, relFS)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	createdSet := make(map[string]struct{})
	ensureDir := func(relDir string) error {
		if relDir == "" || relDir == "." {
			return nil
		}
		// Walk parent components top-down to record only directories we actually create.
		parts := strings.Split(filepath.ToSlash(relDir), "/")
		cur := ""
		for _, p := range parts {
			if p == "" || p == "." {
				continue
			}
			if cur == "" {
				cur = p
			} else {
				cur = filepath.Join(cur, p)
			}
			fullDir := filepath.Join(dstRoot, cur)
			if _, serr := os.Lstat(fullDir); errors.Is(serr, os.ErrNotExist) {
				if merr := os.Mkdir(fullDir, 0o755); merr != nil && !errors.Is(merr, os.ErrExist) {
					return merr
				}
				if _, seen := createdSet[cur]; !seen {
					createdSet[cur] = struct{}{}
					createdDirs = append(createdDirs, cur)
				}
			} else if serr != nil {
				return serr
			}
		}
		return nil
	}
	for _, relDir := range dirsToEnsure {
		if merr := ensureDir(relDir); merr != nil {
			return movedFiles, createdDirs, merr
		}
	}
	movedFiles = make([]string, 0, len(filesToMove))
	for i, relFS := range filesToMove {
		if dir := filepath.Dir(relFS); dir != "." && dir != "" {
			if merr := ensureDir(dir); merr != nil {
				return movedFiles, createdDirs, merr
			}
		}
		src := filepath.Join(srcRoot, relFS)
		dst := filepath.Join(dstRoot, relFS)
		if failRename != nil {
			if ferr := failRename(i, src, dst); ferr != nil {
				return movedFiles, createdDirs, ferr
			}
		}
		if rerr := os.Rename(src, dst); rerr != nil {
			return movedFiles, createdDirs, rerr
		}
		movedFiles = append(movedFiles, relFS)
	}
	return movedFiles, createdDirs, nil
}

func unwindSwappedEntries(worktreePath string, swappedFiles, createdDirs []string) error {
	var firstErr error
	for _, relFS := range swappedFiles {
		if err := os.Remove(filepath.Join(worktreePath, relFS)); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	dirs := append([]string(nil), createdDirs...)
	sort.Slice(dirs, func(i, j int) bool {
		return len(dirs[i]) > len(dirs[j])
	})
	for _, relDir := range dirs {
		_ = os.Remove(filepath.Join(worktreePath, relDir))
	}
	return firstErr
}

func restoreMovedFilesFromBackup(
	backupDir, worktreePath string,
	movedFiles, prunedDirs []string,
	failRename func(index int, src, dst string) error,
) error {
	// Recreate any original directories that were pruned (shallowest first).
	if len(prunedDirs) > 0 {
		dirs := append([]string(nil), prunedDirs...)
		sort.Slice(dirs, func(i, j int) bool {
			return len(dirs[i]) < len(dirs[j])
		})
		for _, relDir := range dirs {
			if err := os.MkdirAll(filepath.Join(worktreePath, relDir), 0o755); err != nil {
				return err
			}
		}
	}
	var firstErr error
	for i, relFS := range movedFiles {
		src := filepath.Join(backupDir, relFS)
		dst := filepath.Join(worktreePath, relFS)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if failRename != nil {
			if ferr := failRename(i, src, dst); ferr != nil {
				if firstErr == nil {
					firstErr = ferr
				}
				continue
			}
		}
		if err := os.Rename(src, dst); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func verifyRestoreFromBackup(backupDir, worktreePath string, movedFiles []string) error {
	for _, relFS := range movedFiles {
		if _, err := os.Lstat(filepath.Join(worktreePath, relFS)); err != nil {
			return fmt.Errorf("restored path %q missing after rollback: %w", relFS, err)
		}
	}
	return verifyBackupDirEmpty(backupDir)
}

func verifyBackupDirEmpty(backupDir string) error {
	var leftover []string
	err := filepath.WalkDir(backupDir, func(full string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if full == backupDir || d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(backupDir, full)
		if rerr != nil {
			rel = full
		}
		leftover = append(leftover, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return err
	}
	if len(leftover) > 0 {
		return fmt.Errorf("backup dir %q still contains %d un-restored file(s) (first: %s)", backupDir, len(leftover), leftover[0])
	}
	return nil
}

func formatUnverifiedRestoreError(opErr, restoreErr error, backupDir, rollbackSnapID string) error {
	if rbID := strings.TrimSpace(rollbackSnapID); rbID != "" {
		return fmt.Errorf(
			"rewind failed (%w) and rollback could not be verified (%v); backup preserved at %s (or recover from snapshot %s via: yoke agents rewind <agent-id> --to snap:%s --code)",
			opErr, restoreErr, backupDir, rbID, rbID,
		)
	}
	return fmt.Errorf(
		"rewind failed (%w) and rollback could not be verified (%v); backup preserved at %s",
		opErr, restoreErr, backupDir,
	)
}

// moveUnexpectedFilesToBackup moves any remaining non-`.git`, non-ignored, non-backslash
// files/symlinks in worktreePath (e.g. files created concurrently by the user during rewind)
// into unexpectedDir via os.Rename rather than deleting them (R3-S1).
func moveUnexpectedFilesToBackup(worktreePath, unexpectedDir string, ignoreDirs []string) ([]string, error) {
	var filesToMove []string
	var dirsToCheck []string
	err := filepath.WalkDir(worktreePath, func(full string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if full == worktreePath {
			return nil
		}
		relFS, rerr := filepath.Rel(worktreePath, full)
		if rerr != nil {
			return rerr
		}
		rel := filepath.ToSlash(relFS)
		if strings.Contains(rel, "\\") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if rel == ".git" || IsGitInternalPath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if shouldIgnoreInternalDir(rel, ignoreDirs) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			dirsToCheck = append(dirsToCheck, relFS)
			return nil
		}
		filesToMove = append(filesToMove, relFS)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(filesToMove) == 0 {
		return nil, nil
	}
	moved := make([]string, 0, len(filesToMove))
	for _, relFS := range filesToMove {
		src := filepath.Join(worktreePath, relFS)
		dst := filepath.Join(unexpectedDir, relFS)
		if merr := os.MkdirAll(filepath.Dir(dst), 0o755); merr != nil {
			return moved, merr
		}
		if rerr := os.Rename(src, dst); rerr != nil {
			return moved, rerr
		}
		moved = append(moved, filepath.ToSlash(relFS))
	}
	sort.Slice(dirsToCheck, func(i, j int) bool {
		return len(dirsToCheck[i]) > len(dirsToCheck[j])
	})
	for _, relDir := range dirsToCheck {
		_ = os.Remove(filepath.Join(worktreePath, relDir))
	}
	return moved, nil
}

// RewindBackupRecovery describes the outcome of scanning and recovering one leftover
// `.yoke-rewind-backup-*` directory inside a local worktree.
type RewindBackupRecovery struct {
	WorktreePath  string
	BackupDir     string
	RestoredFiles int
	SkippedFiles  int
	Committed     bool
	RemovedBackup bool
	Err           error
}

// RecoverLeftoverRewindBackups scans worktreePath for any leftover `.yoke-rewind-stage-*`
// or `.yoke-rewind-backup-*` directories from an interrupted or unverified local rewind.
// Stage directories are removed safely. For each backup directory:
//   - If `.yoke-rewind-committed` is present (N1), the rewind had already verified and
//     committed, so the backup is removed WITHOUT restoring pre-rewind files.
//   - Otherwise, any pre-rewind file missing from worktreePath is moved back via os.Rename
//     (never overwriting existing files, and leaving any `unexpected/` files preserved in place);
//     the backup directory is removed ONLY if 0 files remain inside it.
func RecoverLeftoverRewindBackups(worktreePath string) []RewindBackupRecovery {
	wt := strings.TrimSpace(worktreePath)
	if wt == "" {
		return nil
	}
	ents, err := os.ReadDir(wt)
	if err != nil {
		return nil
	}
	var results []RewindBackupRecovery
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		name := ent.Name()
		full := filepath.Join(wt, name)
		if strings.HasPrefix(name, rewindStageDirPrefix) {
			_ = os.RemoveAll(full)
			continue
		}
		if !strings.HasPrefix(name, rewindBackupDirPrefix) {
			continue
		}
		rec := RewindBackupRecovery{
			WorktreePath: wt,
			BackupDir:    full,
		}
		// N1: If the backup carries the committed marker, the rewind already succeeded and
		// verified before the process crashed; remove the stale backup without resurrecting
		// files the rewind intentionally deleted.
		if _, merr := os.Lstat(filepath.Join(full, rewindBackupCommittedMarker)); merr == nil {
			rec.Committed = true
			if rerr := os.RemoveAll(full); rerr == nil {
				rec.RemovedBackup = true
			} else {
				rec.Err = rerr
			}
			results = append(results, rec)
			continue
		}
		var files []string
		walkErr := filepath.WalkDir(full, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if p == full || d.IsDir() {
				return nil
			}
			rel, rerr := filepath.Rel(full, p)
			if rerr != nil {
				return rerr
			}
			files = append(files, rel)
			return nil
		})
		if walkErr != nil {
			rec.Err = walkErr
			results = append(results, rec)
			continue
		}
		for _, relFS := range files {
			relSlash := filepath.ToSlash(relFS)
			if relSlash == rewindUnexpectedSubdir || strings.HasPrefix(relSlash, rewindUnexpectedSubdir+"/") {
				// R3-S1: Keep unexpected/ preserved in backupDir for manual inspection.
				rec.SkippedFiles++
				continue
			}
			src := filepath.Join(full, relFS)
			dst := filepath.Join(wt, relFS)
			if _, serr := os.Lstat(dst); serr == nil {
				rec.SkippedFiles++
				continue
			} else if !errors.Is(serr, os.ErrNotExist) {
				if rec.Err == nil {
					rec.Err = serr
				}
				continue
			}
			if merr := os.MkdirAll(filepath.Dir(dst), 0o755); merr != nil {
				if rec.Err == nil {
					rec.Err = merr
				}
				continue
			}
			if rerr := os.Rename(src, dst); rerr != nil {
				if rec.Err == nil {
					rec.Err = rerr
				}
				continue
			}
			rec.RestoredFiles++
		}
		if rec.SkippedFiles == 0 && rec.Err == nil && verifyBackupDirEmpty(full) == nil {
			if rerr := os.RemoveAll(full); rerr == nil {
				rec.RemovedBackup = true
			} else {
				rec.Err = rerr
			}
		}
		results = append(results, rec)
	}
	return results
}
