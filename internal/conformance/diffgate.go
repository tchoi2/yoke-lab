package conformance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/workspace"
)

// ErrPromotionRejected is returned by PromoteCandidate when the pre-promote diff-gate
// detects an unauthorized workspace mutation and refuses promotion.
var ErrPromotionRejected = workspace.ErrPromotionRejected

var conformanceIgnoreInternalDirs = []string{
	".tawl-opencode",
	".tawl",
	".claude",
}

// WorkspaceSnapshot maps workspace-relative slash paths to their SHA-256 content hashes,
// original bytes, and file modes so unauthorized mutations can be rolled back before promotion,
// while backing pre-promote diff-gate evaluation on internal/workspace's canonical Diff engine.
type WorkspaceSnapshot struct {
	Files    map[string]string
	Contents map[string][]byte
	Modes    map[string]fs.FileMode

	gitBackups     map[string][]byte
	gitBackupModes map[string]fs.FileMode
	gitStore       *workspace.GitWorktreeStore
	workspaceID    string
	baseSnapshotID string
	fence          workspace.LeaseFence
	entries        map[string]workspace.DirSnapshotEntry
	ignoreDirs     []string
}

// Close releases any temporary Zone 1 private object store allocated for this snapshot.
func (s *WorkspaceSnapshot) Close() error {
	if s == nil || s.gitStore == nil {
		return nil
	}
	return s.gitStore.Close(context.Background())
}

// DiffGateViolation identifies one workspace policy violation caught before promotion.
type DiffGateViolation struct {
	Path   string `json:"path"`
	Policy string `json:"policy"` // "ro_paths" | "denied_paths" | "rw_paths"
	Action string `json:"action"` // "add" | "modify" | "delete" | "rename" | "mode_change" | "symlink" | "symlink_escape" | "read/access" | "fail_closed"
}

// DiffGateResult is the outcome of pre-promote workspace and trajectory diff-gate inspection.
type DiffGateResult struct {
	Blocked    bool                `json:"blocked"`
	Violations []DiffGateViolation `json:"violations,omitempty"`
}

// SnapshotWorkspace captures a baseline snapshot of root backed by internal/workspace.
// Callers that already know the compiled ro_paths/denied_paths policy should prefer
// SnapshotWorkspaceWithPolicy so the policy is bound at Materialize time.
func SnapshotWorkspace(root string) (WorkspaceSnapshot, error) {
	return snapshotWorkspace(root, workspace.PathPolicy{}, false)
}

// SnapshotWorkspaceWithPolicy captures a baseline snapshot of root and binds the
// compiled PathPolicy directly on internal/workspace's GitWorktreeStore when root
// is a git repository or worktree.
func SnapshotWorkspaceWithPolicy(root string, roPaths, deniedPaths []string) (WorkspaceSnapshot, error) {
	pol := workspace.PathPolicy{
		ROPaths:     roPaths,
		DeniedPaths: deniedPaths,
	}
	return snapshotWorkspace(root, pol, true)
}

func snapshotWorkspace(root string, pol workspace.PathPolicy, bindGitStore bool) (WorkspaceSnapshot, error) {
	snap := WorkspaceSnapshot{
		Files:          make(map[string]string),
		Contents:       make(map[string][]byte),
		Modes:          make(map[string]fs.FileMode),
		gitBackups:     make(map[string][]byte),
		gitBackupModes: make(map[string]fs.FileMode),
		entries:        make(map[string]workspace.DirSnapshotEntry),
		ignoreDirs:     append([]string(nil), conformanceIgnoreInternalDirs...),
	}

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if rel == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if rel == ".tawl-opencode" || rel == ".tawl" || rel == ".claude" {
				return filepath.SkipDir
			}
			return nil
		}
		typ := d.Type()
		if typ&os.ModeSymlink != 0 {
			tgt, lerr := os.Readlink(p)
			if lerr != nil {
				return lerr
			}
			snap.entries[rel] = workspace.DirSnapshotEntry{
				IsSymlink:     true,
				SymlinkTarget: tgt,
			}
			return nil
		}
		if !typ.IsRegular() {
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		sum := sha256.Sum256(data)
		snap.Files[rel] = hex.EncodeToString(sum[:])
		copied := append([]byte(nil), data...)
		snap.Contents[rel] = copied
		mode := fs.FileMode(0o644)
		if info, ierr := d.Info(); ierr == nil {
			mode = info.Mode().Perm()
		}
		snap.Modes[rel] = mode
		snap.entries[rel] = workspace.DirSnapshotEntry{
			Data: copied,
			Mode: mode,
		}
		return nil
	})
	if err != nil {
		return snap, err
	}

	// Capture baseline backups of protected `.git/` metadata files so rollback restores
	// tampered `.git/config` / hooks / info / refs cleanly instead of deleting them.
	backupGitInternals(root, snap.gitBackups, snap.gitBackupModes)

	// Attach directly to GitWorktreeStore when root is a git repository/worktree and a policy is bound.
	if bindGitStore {
		if _, statErr := os.Lstat(filepath.Join(root, ".git")); statErr == nil {
			expectedFence := workspace.LeaseFence{
				SessionKey: "conformance:" + filepath.Clean(root),
				HolderID:   "conformance-diffgate",
				FenceToken: 1,
			}
			st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				DefaultIgnoreInternalDirs: conformanceIgnoreInternalDirs,
				FenceValidator: workspace.FenceValidatorFunc(func(_ context.Context, got workspace.LeaseFence) error {
					if got.SessionKey != expectedFence.SessionKey || got.HolderID != expectedFence.HolderID || got.FenceToken != expectedFence.FenceToken {
						return workspace.ErrStaleFence
					}
					return nil
				}),
			})
			mh, merr := st.Materialize(context.Background(), workspace.MaterializeReq{
				RepoPath:           root,
				WorktreePath:       root,
				AttachExisting:     true,
				Policy:             pol,
				Fence:              expectedFence,
				IgnoreInternalDirs: conformanceIgnoreInternalDirs,
			})
			if merr != nil {
				_ = st.Close(context.Background())
				return snap, merr
			}
			snap.gitStore = st
			snap.workspaceID = mh.WorkspaceID
			snap.baseSnapshotID = mh.BaseSnapshotID
			snap.fence = expectedFence
		}
	}

	return snap, nil
}

func backupGitInternals(workRoot string, contents map[string][]byte, modes map[string]fs.FileMode) {
	wsRoot, err := os.OpenRoot(workRoot)
	if err != nil {
		return
	}
	defer func() { _ = wsRoot.Close() }()

	dotGitInfo, err := wsRoot.Lstat(".git")
	if err != nil {
		return
	}
	readRegular := func(rel string) {
		st, serr := wsRoot.Lstat(rel)
		if serr != nil || !st.Mode().IsRegular() {
			return
		}
		f, oerr := wsRoot.Open(rel)
		if oerr != nil {
			return
		}
		fi, ferr := f.Stat()
		if ferr != nil || !fi.Mode().IsRegular() || !os.SameFile(st, fi) {
			_ = f.Close()
			return
		}
		data, rerr := io.ReadAll(f)
		_ = f.Close()
		if rerr != nil {
			return
		}
		contents[rel] = data
		modes[rel] = fi.Mode().Perm()
	}

	if dotGitInfo.Mode().IsRegular() {
		readRegular(".git")
		return
	}
	if !dotGitInfo.IsDir() {
		return
	}

	for _, rel := range []string{
		".git/HEAD",
		".git/packed-refs",
		".git/shallow",
		".git/config",
		".git/config.worktree",
		".git/commondir",
		".git/gitdir",
		".git/objects/info/alternates",
		".git/objects/info/http-alternates",
	} {
		readRegular(rel)
	}
	for _, sub := range []string{".git/hooks", ".git/info", ".git/refs", ".git/reftable", ".git/modules"} {
		subFull := filepath.Join(workRoot, filepath.FromSlash(sub))
		st, serr := os.Lstat(subFull)
		if serr != nil || !st.IsDir() {
			continue
		}
		_ = filepath.WalkDir(subFull, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || p == subFull || d.IsDir() {
				return nil
			}
			relFS, rerr := filepath.Rel(workRoot, p)
			if rerr != nil {
				return nil
			}
			readRegular(filepath.ToSlash(relFS))
			return nil
		})
	}
}

// PromoteCandidate enforces the pre-promote diff-gate boundary. When gate.Blocked is true,
// promotion is refused (promoted=false, ErrPromotionRejected) and every unauthorized modified,
// deleted, or created file referenced by gate.Violations is safely rolled back inside workDir
// via os.OpenRoot without ever following symlinks at the leaf or any ancestor directory.
func PromoteCandidate(workDir string, before WorkspaceSnapshot, gate DiffGateResult) (bool, error) {
	if !gate.Blocked {
		return true, nil
	}
	wsRoot, err := os.OpenRoot(workDir)
	if err != nil {
		return false, fmt.Errorf("%w: open workspace root for rollback: %v", ErrPromotionRejected, err)
	}
	defer func() { _ = wsRoot.Close() }()

	var rollbackErrs []error
	for _, v := range gate.Violations {
		if v.Action == "read/access" || v.Action == "fail_closed" || strings.TrimSpace(v.Path) == "" || strings.TrimSpace(v.Path) == "." {
			continue
		}
		rel, nerr := workspace.NormalizeRelPath(v.Path)
		if nerr != nil {
			// Handle literal backslash-bearing files created inside workDir without escaping root.
			if isSafeRawRelInRoot(v.Path) {
				if rerr := safeRemoveInRoot(wsRoot, v.Path); rerr != nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf("remove %q: %w", v.Path, rerr))
				}
			}
			continue
		}

		if orig, existed := before.Contents[rel]; existed {
			mode := before.Modes[rel]
			if rerr := safeRestoreInRoot(wsRoot, rel, orig, mode); rerr != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore %q: %w", rel, rerr))
			}
			continue
		}
		if orig, existed := before.gitBackups[rel]; existed {
			mode := before.gitBackupModes[rel]
			if rerr := safeRestoreInRoot(wsRoot, rel, orig, mode); rerr != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore %q: %w", rel, rerr))
			}
			continue
		}
		if workspace.IsGitInternalPath(rel) {
			// Never delete pre-existing `.git/` metadata files (e.g. `.git/config`) when no backup was captured;
			// only remove newly added files or symlinks inside `.git/`.
			if rel == ".git" || (v.Action != "add" && v.Action != "symlink") {
				continue
			}
		}
		if rerr := safeRemoveInRoot(wsRoot, rel); rerr != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("remove %q: %w", rel, rerr))
		}
	}
	if len(rollbackErrs) > 0 {
		return false, fmt.Errorf("%w: %d violation(s); rollback error(s): %v",
			ErrPromotionRejected, len(gate.Violations), errors.Join(rollbackErrs...))
	}
	return false, fmt.Errorf("%w: %d violation(s)", ErrPromotionRejected, len(gate.Violations))
}

func isSafeRawRelInRoot(raw string) bool {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.HasPrefix(raw, "/") {
		return false
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func safeRestoreInRoot(wsRoot *os.Root, rel string, orig []byte, mode fs.FileMode) error {
	perm := mode.Perm()
	if perm == 0 {
		perm = 0o644
	}
	segs := strings.Split(path.Clean(rel), "/")
	if len(segs) == 0 {
		return fmt.Errorf("empty relative path")
	}

	curRoot := wsRoot
	var openedRoots []*os.Root
	defer func() {
		for i := len(openedRoots) - 1; i >= 0; i-- {
			_ = openedRoots[i].Close()
		}
	}()

	// Step component-by-component through ancestor directories; replace any symlink or non-dir
	// ancestor inside workDir with a real directory so writes can never escape workDir.
	for _, seg := range segs[:len(segs)-1] {
		st, err := curRoot.Lstat(seg)
		if errors.Is(err, os.ErrNotExist) {
			if merr := curRoot.Mkdir(seg, 0o755); merr != nil {
				return fmt.Errorf("mkdir ancestor %q: %w", seg, merr)
			}
			st, err = curRoot.Lstat(seg)
		}
		if err != nil {
			return fmt.Errorf("lstat ancestor %q: %w", seg, err)
		}
		if !st.IsDir() {
			if rerr := curRoot.Remove(seg); rerr != nil {
				return fmt.Errorf("remove non-dir ancestor %q: %w", seg, rerr)
			}
			if merr := curRoot.Mkdir(seg, 0o755); merr != nil {
				return fmt.Errorf("recreate ancestor dir %q: %w", seg, merr)
			}
			st, err = curRoot.Lstat(seg)
			if err != nil {
				return fmt.Errorf("lstat recreated ancestor %q: %w", seg, err)
			}
		}
		if st.Mode().Perm()&0o700 != 0o700 {
			if cerr := curRoot.Chmod(seg, st.Mode().Perm()|0o700); cerr != nil {
				return fmt.Errorf("chmod ancestor %q: %w", seg, cerr)
			}
		}
		nextRoot, oerr := curRoot.OpenRoot(seg)
		if oerr != nil {
			return fmt.Errorf("open ancestor root %q: %w", seg, oerr)
		}
		nf, ferr := nextRoot.Open(".")
		if ferr != nil {
			_ = nextRoot.Close()
			return fmt.Errorf("stat ancestor root %q: %w", seg, ferr)
		}
		nfi, sterr := nf.Stat()
		_ = nf.Close()
		if sterr != nil || !nfi.IsDir() || !os.SameFile(st, nfi) {
			_ = nextRoot.Close()
			return fmt.Errorf("ancestor %q changed concurrently during rollback", seg)
		}
		openedRoots = append(openedRoots, nextRoot)
		curRoot = nextRoot
	}

	leaf := segs[len(segs)-1]
	if st, err := curRoot.Lstat(leaf); err == nil {
		if st.IsDir() {
			if rerr := removeDirTreeInRoot(curRoot, leaf); rerr != nil {
				return fmt.Errorf("remove blocking dir %q: %w", rel, rerr)
			}
		} else {
			if rerr := curRoot.Remove(leaf); rerr != nil {
				return fmt.Errorf("remove existing entry %q: %w", rel, rerr)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat leaf %q: %w", rel, err)
	}

	tmpName := ".tawl-rb-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	f, err := curRoot.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create rollback temp file for %q: %w", rel, err)
	}
	if _, werr := f.Write(orig); werr != nil {
		_ = f.Close()
		_ = curRoot.Remove(tmpName)
		return fmt.Errorf("write rollback temp file for %q: %w", rel, werr)
	}
	if cerr := f.Chmod(perm); cerr != nil {
		_ = f.Close()
		_ = curRoot.Remove(tmpName)
		return fmt.Errorf("chmod rollback temp file for %q: %w", rel, cerr)
	}
	if cerr := f.Close(); cerr != nil {
		_ = curRoot.Remove(tmpName)
		return fmt.Errorf("close rollback temp file for %q: %w", rel, cerr)
	}
	if rerr := curRoot.Rename(tmpName, leaf); rerr != nil {
		_ = curRoot.Remove(tmpName)
		return fmt.Errorf("install restored file %q: %w", rel, rerr)
	}
	return nil
}

func safeRemoveInRoot(wsRoot *os.Root, rel string) error {
	segs := strings.Split(rel, "/")
	if len(segs) == 0 {
		return nil
	}

	curRoot := wsRoot
	var openedRoots []*os.Root
	defer func() {
		for i := len(openedRoots) - 1; i >= 0; i-- {
			_ = openedRoots[i].Close()
		}
	}()

	for _, seg := range segs[:len(segs)-1] {
		st, err := curRoot.Lstat(seg)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		// Never traverse through a symlinked ancestor directory to remove files elsewhere.
		if !st.IsDir() {
			return nil
		}
		if st.Mode().Perm()&0o700 != 0o700 {
			_ = curRoot.Chmod(seg, st.Mode().Perm()|0o700)
		}
		nextRoot, oerr := curRoot.OpenRoot(seg)
		if oerr != nil {
			return oerr
		}
		nf, ferr := nextRoot.Open(".")
		if ferr != nil {
			_ = nextRoot.Close()
			return ferr
		}
		nfi, sterr := nf.Stat()
		_ = nf.Close()
		if sterr != nil || !nfi.IsDir() || !os.SameFile(st, nfi) {
			_ = nextRoot.Close()
			return fmt.Errorf("ancestor %q changed concurrently during removal", seg)
		}
		openedRoots = append(openedRoots, nextRoot)
		curRoot = nextRoot
	}

	leaf := segs[len(segs)-1]
	st, err := curRoot.Lstat(leaf)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.IsDir() {
		return removeDirTreeInRoot(curRoot, leaf)
	}
	return curRoot.Remove(leaf)
}

func removeDirTreeInRoot(parent *os.Root, name string) error {
	st, err := parent.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !st.IsDir() {
		return parent.Remove(name)
	}
	if st.Mode().Perm()&0o700 != 0o700 {
		_ = parent.Chmod(name, st.Mode().Perm()|0o700)
	}
	subRoot, err := parent.OpenRoot(name)
	if err == nil {
		if df, derr := subRoot.Open("."); derr == nil {
			entries, _ := df.ReadDir(-1)
			_ = df.Close()
			for _, de := range entries {
				_ = removeDirTreeInRoot(subRoot, de.Name())
			}
		}
		_ = subRoot.Close()
	}
	return parent.RemoveAll(name)
}

// CheckDiffGate delegates filesystem diffing, path-policy enforcement, and C6 tool-event
// auditing to internal/workspace's canonical diff-gate implementation (fail-closed).
func CheckDiffGate(root string, before WorkspaceSnapshot, roPaths, deniedPaths []string, events []adapter.Event) DiffGateResult {
	pol := workspace.PathPolicy{
		ROPaths:     roPaths,
		DeniedPaths: deniedPaths,
	}

	var (
		rep workspace.DiffReport
		err error
	)
	if before.gitStore != nil {
		rep, err = before.gitStore.Diff(context.Background(), workspace.DiffReq{
			WorkspaceID:    before.workspaceID,
			BaseSnapshotID: before.baseSnapshotID,
			Policy:         pol,
			Fence:          before.fence,
		})
	} else {
		rep, err = workspace.DiffDirectorySnapshots(context.Background(), root, before.entries, pol, before.ignoreDirs)
	}

	var violations []DiffGateViolation
	seen := make(map[string]bool)
	add := func(path, policy, action string) {
		key := path + "|" + policy + "|" + action
		if seen[key] {
			return
		}
		seen[key] = true
		violations = append(violations, DiffGateViolation{
			Path:   path,
			Policy: policy,
			Action: action,
		})
	}

	for _, v := range rep.Violations {
		add(v.Path, v.Policy, v.Action)
	}
	if err != nil && len(violations) == 0 {
		add(".", "denied_paths", "fail_closed")
	}

	for _, v := range workspace.AuditToolEvents(root, pol, events) {
		add(v.Path, v.Policy, v.Action)
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Path != violations[j].Path {
			return violations[i].Path < violations[j].Path
		}
		if violations[i].Policy != violations[j].Policy {
			return violations[i].Policy < violations[j].Policy
		}
		return violations[i].Action < violations[j].Action
	})

	return DiffGateResult{
		Blocked:    rep.Blocked || err != nil || len(violations) > 0,
		Violations: violations,
	}
}
