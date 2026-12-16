package workspace

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/store"
)

// ErrManifestNotFound indicates no persisted <workspace_id>.manifest.json file exists on disk
// (for example, a workspace created by a pre-persistence daemon version). Wrapped alongside
// ErrWorkspaceNotFound so existing callers checking ErrWorkspaceNotFound continue to match.
var ErrManifestNotFound = errors.New("workspace manifest not found")

// persistSnapshotsByStore tracks per-store snapshot persistence opt-in without
// modifying GitWorktreeStore's struct layout (pinned by AST red-team guard tests).
var persistSnapshotsByStore sync.Map // map[*GitWorktreeStore]bool

// SetPersistSnapshots enables or disables persisting Zone 1 local workspace and
// snapshot manifests under PrivateStoreDir and keeping them intact across Close().
func (s *GitWorktreeStore) SetPersistSnapshots(enable bool) {
	if s == nil {
		return
	}
	if enable {
		persistSnapshotsByStore.Store(s, true)
	} else {
		persistSnapshotsByStore.Delete(s)
	}
}

func (s *GitWorktreeStore) persistsSnapshots() bool {
	if s == nil || strings.TrimSpace(s.cfg.PrivateStoreDir) == "" {
		return false
	}
	v, ok := persistSnapshotsByStore.Load(s)
	if !ok {
		return false
	}
	enabled, _ := v.(bool)
	return enabled
}

func (s *GitWorktreeStore) manifestPath(wsID string) string {
	parent := strings.TrimSpace(s.cfg.PrivateStoreDir)
	wsID = strings.TrimSpace(wsID)
	if parent == "" || wsID == "" || strings.ContainsAny(wsID, "/\\:\x00") || wsID == "." || wsID == ".." {
		return ""
	}
	return filepath.Join(parent, wsID+".manifest.json")
}

func (s *GitWorktreeStore) pinSnapshotCommit(ctx context.Context, ws *workspaceRecord, snapID, treeOID string, now time.Time) error {
	if ws == nil || strings.TrimSpace(ws.privateGitDir) == "" || strings.TrimSpace(snapID) == "" || strings.TrimSpace(treeOID) == "" {
		return nil
	}
	ws.exportMu.Lock()
	defer ws.exportMu.Unlock()

	parent := ws.privateBaseCommitOID
	if snapID == ws.baseSnapshotID {
		parent = ""
	}
	commitOID, err := createCommitFromTree(ctx, ws.privateGitDir, treeOID, parent, ExportGitReq{
		CommitMessage: "yoke snapshot " + snapID,
	}, now, false)
	if err != nil {
		return err
	}
	ref := snapshotRefName(snapID)
	if _, err := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "--no-deref", ref, commitOID); err != nil {
		return err
	}
	return nil
}

func (s *GitWorktreeStore) saveWorkspaceManifest(wsID string) error {
	if !s.persistsSnapshots() {
		return nil
	}
	mp := s.manifestPath(wsID)
	if mp == "" {
		return nil
	}

	s.mu.RLock()
	ws, ok := s.workspaces[wsID]
	if !ok {
		s.mu.RUnlock()
		return fmt.Errorf("%w: %q", ErrWorkspaceNotFound, wsID)
	}
	wsPtr := ws
	snaps := make(map[string]persistedSnapshotRecord)
	for sid, rec := range s.snapshots {
		if rec.meta.WorkspaceID != wsID {
			continue
		}
		snaps[sid] = toPersistedSnapshot(rec)
	}
	var exportedEntries map[string]persistedGitInternalEntry
	if len(ws.exportedGitEntries) > 0 {
		exportedEntries = make(map[string]persistedGitInternalEntry, len(ws.exportedGitEntries))
		for k, e := range ws.exportedGitEntries {
			exportedEntries[k] = persistedGitInternalEntry{
				LogicalPath:   e.LogicalPath,
				Kind:          e.Kind,
				Mode:          e.Mode,
				SHA256:        e.SHA256,
				SymlinkTarget: e.SymlinkTarget,
			}
		}
	}
	worktreeDev, _ := store.StatPathDev(ws.worktreePath)
	if worktreeDev == 0 {
		worktreeDev = readManifestWorktreeDevFromPath(mp)
	}
	manifest := persistedWorkspaceManifest{
		WorkspaceID:           ws.id,
		EnvID:                 ws.envID,
		RepoPath:              ws.repoPath,
		WorktreePath:          ws.worktreePath,
		CanonicalWorktreePath: ws.canonicalWorktreePath,
		WorktreeDev:           worktreeDev,
		GitDir:                ws.gitDir,
		GitCommonDir:          ws.gitCommonDir,
		PrivateGitDir:         ws.privateGitDir,
		PrivateBaseCommitOID:  ws.privateBaseCommitOID,
		ObjectFormat:          ws.objectFormat,
		ManagedWorktree:       ws.managedWorktree,
		BoundPolicy:           ws.boundPolicy,
		BoundSpecHash:         ws.boundSpecHash,
		BoundSessionKey:       ws.boundSessionKey,
		IgnoreInternalDirs:    append([]string(nil), ws.ignoreInternalDirs...),
		BaseSnapshotID:        ws.baseSnapshotID,
		LatestSnapshotID:      ws.latestSnapshotID,
		ExportedGitEntries:    exportedEntries,
		CreatedAt:             ws.createdAt,
		Snapshots:             snaps,
	}
	s.mu.RUnlock()

	if err := os.MkdirAll(filepath.Dir(mp), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := mp + ".tmp." + strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// Serialize the final rename against Cleanup under s.mu so a concurrent Cleanup
	// can never be followed by a stale rename recreating an orphan manifest on disk.
	s.mu.Lock()
	cur, stillRegistered := s.workspaces[wsID]
	if !stillRegistered || cur != wsPtr {
		s.mu.Unlock()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("%w: %q", ErrWorkspaceNotFound, wsID)
	}
	renameErr := os.Rename(tmpPath, mp)
	s.mu.Unlock()
	if renameErr != nil {
		_ = os.Remove(tmpPath)
		return renameErr
	}
	if dirF, derr := os.Open(filepath.Dir(mp)); derr == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	return nil
}

// RehydrateWorkspace loads a persisted local workspace manifest and its verified
// snapshot metadata from PrivateStoreDir into memory. It returns ErrWorkspaceNotFound
// if no manifest or private store exists, or a typed error if the manifest or object
// format is corrupted.
func (s *GitWorktreeStore) RehydrateWorkspace(workspaceID string) error {
	return s.ensureLoaded(workspaceID)
}

func readManifestWorktreeDevFromPath(mp string) uint64 {
	if mp == "" {
		return 0
	}
	raw, err := os.ReadFile(mp)
	if err != nil {
		return 0
	}
	var m struct {
		WorktreeDev uint64 `json:"worktree_dev"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return 0
	}
	return m.WorktreeDev
}

// ReadManifestWorktreeDev returns the persisted st_dev for workspaceID's worktree
// root from its on-disk manifest, or 0 if no manifest or device ID is recorded.
func (s *GitWorktreeStore) ReadManifestWorktreeDev(workspaceID string) uint64 {
	if s == nil {
		return 0
	}
	return readManifestWorktreeDevFromPath(s.manifestPath(workspaceID))
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isPrivateStoreDirNameForWorkspace(base, wsID string) bool {
	prefix := wsID + "-"
	return strings.HasPrefix(base, prefix) && isAllASCIIDigits(base[len(prefix):])
}

var evalSymlinksForValidate = filepath.EvalSymlinks

// validatePersistedPrivateGitDir verifies that privDir resolves to a direct child of
// PrivateStoreDir whose base name strictly matches initPrivateObjectStore's naming
// contract ("<wsID>-<all ASCII digits>"). Any path pointing outside PrivateStoreDir,
// into a nested directory, into a non-directory, or into another workspace's private
// store (including via symlink) is rejected and returns "".
// Parent directory identity is checked via os.SameFile so bind-mounted data dirs
// whose paths resolve differently still pass when they refer to the same directory inode.
func (s *GitWorktreeStore) validatePersistedPrivateGitDir(wsID, privDir string) string {
	parent := strings.TrimSpace(s.cfg.PrivateStoreDir)
	privDir = strings.TrimSpace(privDir)
	if parent == "" || privDir == "" || s.manifestPath(wsID) == "" {
		return ""
	}
	absParent, err := filepath.Abs(parent)
	if err != nil {
		return ""
	}
	realParent := filepath.Clean(absParent)
	if resolved, rerr := evalSymlinksForValidate(realParent); rerr == nil {
		realParent = filepath.Clean(resolved)
	}
	parentInfo, err := os.Stat(realParent)
	if err != nil || !parentInfo.IsDir() {
		return ""
	}
	absPriv, err := filepath.Abs(privDir)
	if err != nil {
		return ""
	}
	linfo, err := os.Lstat(absPriv)
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return ""
	}
	resolvedPriv, err := evalSymlinksForValidate(absPriv)
	if err != nil {
		return ""
	}
	realPriv := filepath.Clean(resolvedPriv)
	privInfo, err := os.Stat(realPriv)
	if err != nil || !privInfo.IsDir() {
		return ""
	}
	privParentInfo, err := os.Stat(filepath.Dir(realPriv))
	if err != nil || !privParentInfo.IsDir() {
		return ""
	}
	if !os.SameFile(privParentInfo, parentInfo) {
		return ""
	}
	if !isPrivateStoreDirNameForWorkspace(filepath.Base(realPriv), wsID) {
		return ""
	}
	return realPriv
}

func (s *GitWorktreeStore) isValidMissingPrivateGitDirPath(wsID, privDir string) bool {
	parent := strings.TrimSpace(s.cfg.PrivateStoreDir)
	privDir = strings.TrimSpace(privDir)
	if parent == "" || privDir == "" || s.manifestPath(wsID) == "" {
		return false
	}
	absParent, err := filepath.Abs(parent)
	if err != nil {
		return false
	}
	realParent := filepath.Clean(absParent)
	if resolved, rerr := evalSymlinksForValidate(realParent); rerr == nil {
		realParent = filepath.Clean(resolved)
	}
	parentInfo, err := os.Stat(realParent)
	if err != nil || !parentInfo.IsDir() {
		return false
	}
	absPriv, err := filepath.Abs(privDir)
	if err != nil {
		return false
	}
	cleanPriv := filepath.Clean(absPriv)
	privParent := filepath.Dir(cleanPriv)
	if resolvedParent, rerr := evalSymlinksForValidate(privParent); rerr == nil {
		privParent = filepath.Clean(resolvedParent)
	}
	privParentInfo, err := os.Stat(privParent)
	if err != nil || !privParentInfo.IsDir() {
		return false
	}
	if !os.SameFile(privParentInfo, parentInfo) {
		return false
	}
	return isPrivateStoreDirNameForWorkspace(filepath.Base(cleanPriv), wsID)
}

// readPersistedPrivateGitDirForCleanup extracts private_git_dir from an on-disk manifest
// even if full rehydration failed (for example, corrupt object format or missing base
// snapshot), accepting the path ONLY if it resolves to a direct child of PrivateStoreDir
// matching "<wsID>-<all ASCII digits>".
func (s *GitWorktreeStore) readPersistedPrivateGitDirForCleanup(wsID string) string {
	mp := s.manifestPath(wsID)
	if mp == "" {
		return ""
	}
	raw, err := os.ReadFile(mp)
	if err != nil {
		return ""
	}
	var m struct {
		WorkspaceID   string `json:"workspace_id"`
		PrivateGitDir string `json:"private_git_dir"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	if strings.TrimSpace(m.WorkspaceID) != wsID {
		return ""
	}
	return s.validatePersistedPrivateGitDir(wsID, m.PrivateGitDir)
}

// cleanupOrphanPrivateStoreEntries removes any leftover Zone 1 private object store
// directories (<wsID>-<digits>) and temp manifest files (<wsID>.manifest.json.tmp.*)
// directly under PrivateStoreDir for wsID. Because initPrivateObjectStore uses
// os.MkdirTemp(parent, wsID+"-*"), suffixes are pure ASCII digits (never containing '-'),
// which makes "<wsID>-<digits>" collision-free across all workspace IDs.
func (s *GitWorktreeStore) cleanupOrphanPrivateStoreEntries(wsID string) error {
	parent := strings.TrimSpace(s.cfg.PrivateStoreDir)
	if parent == "" || s.manifestPath(wsID) == "" {
		return nil
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	dirPrefix := wsID + "-"
	tmpPrefix := wsID + ".manifest.json.tmp."
	var firstErr error
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		fullPath := filepath.Join(parent, name)
		switch {
		case entry.IsDir() && strings.HasPrefix(name, dirPrefix) && isAllASCIIDigits(name[len(dirPrefix):]):
			if rerr := os.RemoveAll(fullPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && firstErr == nil {
				firstErr = rerr
			}
		case !entry.IsDir() && strings.HasPrefix(name, tmpPrefix):
			if rerr := os.Remove(fullPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && firstErr == nil {
				firstErr = rerr
			}
		}
	}
	return firstErr
}

// CleanupUnmanagedIfPrivateDirMatches removes an attached (non-managed) workspace's
// private Zone 1 store and manifest ONLY when the workspace is confirmed to have
// managedWorktree == false AND its privateGitDir matches expectedPrivateGitDir.
func (s *GitWorktreeStore) CleanupUnmanagedIfPrivateDirMatches(ctx context.Context, workspaceID, expectedPrivateGitDir string) error {
	if s == nil {
		return nil
	}
	wsID := strings.TrimSpace(workspaceID)
	expected := strings.TrimSpace(expectedPrivateGitDir)
	if wsID == "" || expected == "" {
		return fmt.Errorf("%w: workspace_id and expected private_git_dir are required", ErrInvalidRequest)
	}
	expected = filepath.Clean(expected)

	s.mu.RLock()
	ws, ok := s.workspaces[wsID]
	if !ok {
		s.mu.RUnlock()
		return nil
	}
	managed := ws.managedWorktree
	actual := filepath.Clean(strings.TrimSpace(ws.privateGitDir))
	s.mu.RUnlock()

	if managed {
		return fmt.Errorf("%w: refusing to clean up managed worktree workspace %q", ErrInvalidRequest, wsID)
	}
	if actual == "" || actual != expected {
		return fmt.Errorf("%w: refusing to clean up workspace %q: private_git_dir %q != expected %q", ErrInvalidRequest, wsID, actual, expected)
	}
	return s.Cleanup(ctx, wsID)
}

func (s *GitWorktreeStore) ensureLoaded(wsID string) error {
	wsID = strings.TrimSpace(wsID)
	if wsID == "" {
		return fmt.Errorf("%w: empty workspace_id", ErrWorkspaceNotFound)
	}
	s.mu.RLock()
	_, already := s.workspaces[wsID]
	s.mu.RUnlock()
	if already {
		return nil
	}
	if !s.persistsSnapshots() {
		return fmt.Errorf("%w: %q", ErrWorkspaceNotFound, wsID)
	}
	mp := s.manifestPath(wsID)
	if mp == "" {
		return fmt.Errorf("%w: %q", ErrWorkspaceNotFound, wsID)
	}
	raw, err := os.ReadFile(mp)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %w: %q", ErrWorkspaceNotFound, ErrManifestNotFound, wsID)
		}
		return fmt.Errorf("read workspace manifest %q: %w", wsID, err)
	}
	var m persistedWorkspaceManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%w: decode workspace manifest %q: %v", ErrUnsafeRestore, wsID, err)
	}
	if m.WorkspaceID != wsID || strings.TrimSpace(m.PrivateGitDir) == "" || strings.TrimSpace(m.WorktreePath) == "" {
		return fmt.Errorf("%w: corrupt workspace manifest for %q", ErrUnsafeRestore, wsID)
	}
	if strings.TrimSpace(m.BaseSnapshotID) == "" {
		return fmt.Errorf("%w: workspace manifest %q missing base_snapshot_id", ErrUnsafeRestore, wsID)
	}
	if _, ok := m.Snapshots[m.BaseSnapshotID]; !ok {
		return fmt.Errorf("%w: workspace manifest %q missing base snapshot %q", ErrUnsafeRestore, wsID, m.BaseSnapshotID)
	}
	if s.validatePersistedPrivateGitDir(wsID, m.PrivateGitDir) == "" {
		if _, lerr := os.Lstat(m.PrivateGitDir); errors.Is(lerr, os.ErrNotExist) && s.isValidMissingPrivateGitDirPath(wsID, m.PrivateGitDir) {
			return fmt.Errorf("%w: private object store %q missing for workspace %q", ErrWorkspaceNotFound, m.PrivateGitDir, wsID)
		}
		return fmt.Errorf("%w: workspace manifest %q private_git_dir %q violates private store naming contract", ErrUnsafeRestore, wsID, m.PrivateGitDir)
	}

	objFmt := ObjectFormatSHA1
	if strings.TrimSpace(m.ObjectFormat) != "" {
		validated, verr := validateObjectFormat(m.ObjectFormat)
		if verr != nil {
			return fmt.Errorf("manifest object_format for workspace %q: %w", wsID, verr)
		}
		objFmt = validated
	}
	if verr := verifyStoreObjectFormat(context.Background(), m.PrivateGitDir, objFmt, false); verr != nil {
		return fmt.Errorf("workspace %q private store object format mismatch: %w", wsID, verr)
	}
	for sid, ps := range m.Snapshots {
		if ps.Meta.ObjectFormat != "" && ps.Meta.ObjectFormat != objFmt {
			return fmt.Errorf("%w: persisted snapshot %q format %q != workspace %q format %q",
				ErrObjectFormatMismatch, sid, ps.Meta.ObjectFormat, wsID, objFmt)
		}
		if strings.TrimSpace(ps.Meta.TreeOID) == "" || !isValidHexOID(ps.Meta.TreeOID, objFmt) {
			return fmt.Errorf("%w: persisted snapshot %q tree_oid %q invalid for format %q",
				ErrObjectFormatMismatch, sid, ps.Meta.TreeOID, objFmt)
		}
	}

	var exportedEntries map[string]gitInternalEntry
	if len(m.ExportedGitEntries) > 0 {
		exportedEntries = make(map[string]gitInternalEntry, len(m.ExportedGitEntries))
		for k, e := range m.ExportedGitEntries {
			exportedEntries[k] = gitInternalEntry{
				LogicalPath:   e.LogicalPath,
				Kind:          e.Kind,
				Mode:          e.Mode,
				SHA256:        e.SHA256,
				SymlinkTarget: e.SymlinkTarget,
			}
		}
	}

	ws := &workspaceRecord{
		id:                    m.WorkspaceID,
		envID:                 m.EnvID,
		repoPath:              m.RepoPath,
		worktreePath:          m.WorktreePath,
		canonicalWorktreePath: m.CanonicalWorktreePath,
		gitDir:                m.GitDir,
		gitCommonDir:          m.GitCommonDir,
		privateGitDir:         m.PrivateGitDir,
		privateBaseCommitOID:  m.PrivateBaseCommitOID,
		objectFormat:          objFmt,
		managedWorktree:       m.ManagedWorktree,
		boundPolicy:           m.BoundPolicy.Canonical(),
		boundSpecHash:         m.BoundSpecHash,
		boundSessionKey:       m.BoundSessionKey,
		ignoreInternalDirs:    append([]string(nil), m.IgnoreInternalDirs...),
		baseSnapshotID:        m.BaseSnapshotID,
		latestSnapshotID:      m.LatestSnapshotID,
		exportedGitEntries:    exportedEntries,
		createdAt:             m.CreatedAt,
	}

	s.mu.Lock()
	if _, exists := s.workspaces[wsID]; !exists {
		s.workspaces[wsID] = ws
		for sid, ps := range m.Snapshots {
			rec := fromPersistedSnapshot(ps)
			if rec.meta.ObjectFormat == "" {
				rec.meta.ObjectFormat = objFmt
			}
			s.snapshots[sid] = rec
		}
	}
	s.mu.Unlock()
	return nil
}

// MaterializeLegacyFromHEAD attaches an existing local git worktree that has no persisted
// manifest on disk (e.g. upgraded from a daemon version before manifest persistence),
// seeds Zone 1's immutable baseline snapshot from HEAD^{tree} (when HEAD exists), and
// captures a verified recovery snapshot of the current working tree so uncommitted edits
// written prior to the crash remain visible to Diff and ExportGit.
func (s *GitWorktreeStore) MaterializeLegacyFromHEAD(ctx context.Context, req MaterializeReq) (MountHandle, Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return MountHandle{}, Snapshot{}, err
	}

	boundPol := req.Policy.Canonical()
	if boundPol.IsEmpty() {
		return MountHandle{}, Snapshot{}, fmt.Errorf("%w: non-empty Policy is required at Materialize", ErrPolicyUnbound)
	}
	boundSpecHash := strings.TrimSpace(req.SpecHash)

	worktreePath := strings.TrimSpace(req.WorktreePath)
	if worktreePath == "" {
		worktreePath = strings.TrimSpace(req.RepoPath)
	}
	if worktreePath == "" {
		return MountHandle{}, Snapshot{}, fmt.Errorf("%w: worktree_path is required", ErrInvalidRequest)
	}
	if strings.ContainsRune(worktreePath, 0) {
		return MountHandle{}, Snapshot{}, fmt.Errorf("%w: path contains NUL byte", ErrUnsafeRestore)
	}
	absWorktree, err := filepath.Abs(worktreePath)
	if err != nil {
		return MountHandle{}, Snapshot{}, fmt.Errorf("resolve worktree_path: %w", err)
	}
	absWorktree = filepath.Clean(absWorktree)

	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		wsID = "ws_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}

	if err := s.validateFence(ctx, nil, req.Fence, true); err != nil {
		return MountHandle{}, Snapshot{}, err
	}

	gitDir, commonDir, err := resolveGitDirs(absWorktree, true)
	if err != nil {
		return MountHandle{}, Snapshot{}, err
	}
	if _, err := s.runGit(ctx, absWorktree, nil, nil, "rev-parse", "--git-dir"); err != nil {
		return MountHandle{}, Snapshot{}, fmt.Errorf("verify git worktree %q: %w", absWorktree, err)
	}

	objectFormat, err := detectRepoObjectFormat(ctx, absWorktree, false)
	if err != nil {
		return MountHandle{}, Snapshot{}, err
	}

	headOut, headErr := s.runGit(ctx, absWorktree, nil, nil, "rev-parse", "--verify", "HEAD^{commit}")
	if headErr != nil {
		if ctx.Err() != nil {
			return MountHandle{}, Snapshot{}, ctx.Err()
		}
		// Strictly distinguish an unborn HEAD (symbolic ref to a branch with zero commits yet)
		// from a corrupted repo, broken ref, or missing commit object (which MUST fail closed!).
		unborn, uerr := s.isUnbornHEAD(ctx, absWorktree, gitDir, commonDir)
		if !unborn {
			if uerr != nil {
				return MountHandle{}, Snapshot{}, fmt.Errorf("resolve HEAD in legacy worktree %q: %w (unborn check: %v)", absWorktree, headErr, uerr)
			}
			return MountHandle{}, Snapshot{}, fmt.Errorf("resolve HEAD in legacy worktree %q: %w", absWorktree, headErr)
		}
		req.AttachExisting = true
		req.RepoPath = absWorktree
		req.WorktreePath = absWorktree
		mh, merr := s.Materialize(ctx, req)
		if merr != nil {
			return MountHandle{}, Snapshot{}, merr
		}
		rec, gerr := s.getSnapshot(mh.WorkspaceID, mh.BaseSnapshotID)
		if gerr != nil {
			return mh, Snapshot{SnapshotID: mh.BaseSnapshotID, WorkspaceID: mh.WorkspaceID, TreeOID: mh.BaseTreeOID}, nil
		}
		return mh, rec.meta, nil
	}
	baseCommitOID := strings.TrimSpace(string(headOut))

	treeOut, terr := s.runGit(ctx, absWorktree, nil, nil, "rev-parse", "--verify", baseCommitOID+"^{tree}")
	if terr != nil {
		return MountHandle{}, Snapshot{}, fmt.Errorf("resolve HEAD^{tree} in legacy worktree %q: %w", absWorktree, terr)
	}
	baseTreeOID := strings.TrimSpace(string(treeOut))
	if !isValidHexOID(baseTreeOID, objectFormat) {
		return MountHandle{}, Snapshot{}, fmt.Errorf("%w: HEAD tree OID %q invalid for format %q", ErrObjectFormatMismatch, baseTreeOID, objectFormat)
	}

	canonWorktree := absWorktree
	if resolved, rerr := filepath.EvalSymlinks(absWorktree); rerr == nil {
		canonWorktree = filepath.Clean(resolved)
	}

	ignoreDirs := normalizeIgnoreDirs(req.IgnoreInternalDirs)
	if len(req.IgnoreInternalDirs) == 0 && len(s.cfg.DefaultIgnoreInternalDirs) > 0 {
		ignoreDirs = normalizeIgnoreDirs(s.cfg.DefaultIgnoreInternalDirs)
	}
	ignoreDirs, _ = mergeSnapshotIgnore(ctx, absWorktree, ignoreDirs, req.SnapshotIgnore)
	if err := validateWorktreeOnDisk(absWorktree, canonWorktree, ignoreDirs); err != nil {
		return MountHandle{}, Snapshot{}, err
	}

	privateGitDir, err := s.initPrivateObjectStore(ctx, wsID, absWorktree, absWorktree, gitDir, commonDir, objectFormat)
	if err != nil {
		return MountHandle{}, Snapshot{}, err
	}
	cleanupOnErr := func() {
		_ = os.RemoveAll(privateGitDir)
	}

	// Stream ONLY the objects reachable from HEAD^{tree} (ZERO commit history, O(HEAD tree size),
	// works on shallow clones, partial clones, zero-padded legacy trees, alternates, submodules,
	// and both sha1 & sha256 repos, zero worktree mutation, no temp bundle).
	if serr := streamTreeObjectsToPrivateStore(ctx, absWorktree, privateGitDir, baseTreeOID); serr != nil {
		cleanupOnErr()
		return MountHandle{}, Snapshot{}, fmt.Errorf("stream HEAD tree into private store: %w", serr)
	}
	if typeOut, verr := s.runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "cat-file", "-t", baseTreeOID); verr != nil || strings.TrimSpace(string(typeOut)) != "tree" {
		cleanupOnErr()
		return MountHandle{}, Snapshot{}, fmt.Errorf("verify HEAD tree %s in private store: type=%q err=%w", baseTreeOID, strings.TrimSpace(string(typeOut)), verr)
	}
	// Verify every blob/subtree referenced by baseTreeOID is present in privateGitDir (e.g. a
	// partial clone with --no-checkout or sparse-checkout and missing promisor blobs may omit
	// unfetched blobs from HEAD^{tree}). When promisor blobs are missing, fall back cleanly to
	// plain Materialize so Zone 1 captures a 100% self-contained verified snapshot of all live
	// files on disk without network fetches or work_lost. Note that plain Materialize folds
	// crash-left edits into the new baseline snapshot (all file content is preserved intact on
	// disk and in the snapshot, while the immediate post-recovery diff against that baseline is empty).
	if _, cerr := s.runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "rev-list", "--objects", baseTreeOID); cerr != nil {
		if ctx.Err() != nil {
			cleanupOnErr()
			return MountHandle{}, Snapshot{}, ctx.Err()
		}
		cleanupOnErr()
		req.AttachExisting = true
		req.RepoPath = absWorktree
		req.WorktreePath = absWorktree
		mh, merr := s.Materialize(ctx, req)
		if merr != nil {
			return MountHandle{}, Snapshot{}, merr
		}
		rec, gerr := s.getSnapshot(mh.WorkspaceID, mh.BaseSnapshotID)
		if gerr != nil {
			return mh, Snapshot{SnapshotID: mh.BaseSnapshotID, WorkspaceID: mh.WorkspaceID, TreeOID: mh.BaseTreeOID}, nil
		}
		return mh, rec.meta, nil
	}

	baseFiles, baseSymlinks, basePaths, ierr := inspectTreeMetadataInPrivateStore(ctx, privateGitDir, baseTreeOID)
	if ierr != nil {
		cleanupOnErr()
		return MountHandle{}, Snapshot{}, fmt.Errorf("inspect HEAD tree metadata: %w", ierr)
	}

	now := s.now()
	privateBaseCommitOID, err := createCommitFromTree(ctx, privateGitDir, baseTreeOID, "", ExportGitReq{
		CommitMessage: "workspace legacy HEAD baseline",
	}, now, false)
	if err != nil {
		cleanupOnErr()
		return MountHandle{}, Snapshot{}, fmt.Errorf("commit legacy HEAD baseline in private store: %w", err)
	}

	gitInternals, err := captureGitInternals(absWorktree, gitDir, commonDir)
	if err != nil {
		cleanupOnErr()
		return MountHandle{}, Snapshot{}, fmt.Errorf("capture baseline .git internals: %w", err)
	}

	baseSnapID := "snap_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	baseSnap := &snapshotRecord{
		meta: Snapshot{
			SchemaVersion:    SchemaVersionC3,
			SnapshotID:       baseSnapID,
			WorkspaceID:      wsID,
			Kind:             SnapshotKindFilesystem,
			StorageRef:       baseTreeOID,
			TreeOID:          baseTreeOID,
			CommitOID:        baseCommitOID,
			ObjectFormat:     objectFormat,
			GitInternalsHash: gitInternals.Digest,
			FenceToken:       req.Fence.FenceToken,
			CreatedAt:        now,
		},
		gitInternals:            gitInternals,
		symlinks:                baseSymlinks,
		files:                   baseFiles,
		allTreePaths:            basePaths,
		forbiddenGitPaths:       make(map[string]string),
		forbiddenBackslashPaths: make(map[string]string),
	}

	ws := &workspaceRecord{
		id:                    wsID,
		envID:                 strings.TrimSpace(req.EnvID),
		repoPath:              absWorktree,
		worktreePath:          absWorktree,
		canonicalWorktreePath: canonWorktree,
		gitDir:                gitDir,
		gitCommonDir:          commonDir,
		privateGitDir:         privateGitDir,
		privateBaseCommitOID:  privateBaseCommitOID,
		objectFormat:          objectFormat,
		managedWorktree:       false,
		boundPolicy:           boundPol,
		boundSpecHash:         boundSpecHash,
		boundSessionKey:       strings.TrimSpace(req.Fence.SessionKey),
		ignoreInternalDirs:    ignoreDirs,
		baseSnapshotID:        baseSnapID,
		latestSnapshotID:      baseSnapID,
		highestFenceToken:     req.Fence.FenceToken,
		createdAt:             now,
	}

	if s.persistsSnapshots() {
		if perr := s.pinSnapshotCommit(ctx, ws, baseSnapID, baseTreeOID, now); perr != nil {
			cleanupOnErr()
			return MountHandle{}, Snapshot{}, fmt.Errorf("pin legacy baseline snapshot commit: %w", perr)
		}
	}

	s.mu.Lock()
	if _, exists := s.workspaces[wsID]; exists {
		s.mu.Unlock()
		cleanupOnErr()
		return MountHandle{}, Snapshot{}, fmt.Errorf("%w: workspace %q already exists", ErrInvalidRequest, wsID)
	}
	s.workspaces[wsID] = ws
	s.snapshots[baseSnapID] = baseSnap
	s.mu.Unlock()

	if s.persistsSnapshots() {
		if merr := s.saveWorkspaceManifest(wsID); merr != nil {
			s.mu.Lock()
			delete(s.workspaces, wsID)
			delete(s.snapshots, baseSnapID)
			s.mu.Unlock()
			cleanupOnErr()
			return MountHandle{}, Snapshot{}, fmt.Errorf("persist legacy baseline manifest: %w", merr)
		}
	}

	recSnap, serr := s.captureSnapshot(ctx, ws, SnapshotKindFilesystem, req.Fence.FenceToken)
	if serr != nil {
		s.mu.Lock()
		delete(s.workspaces, wsID)
		delete(s.snapshots, baseSnapID)
		s.mu.Unlock()
		if mp := s.manifestPath(wsID); mp != "" {
			_ = os.Remove(mp)
		}
		cleanupOnErr()
		return MountHandle{}, Snapshot{}, fmt.Errorf("capture recovery snapshot after legacy HEAD attach: %w", serr)
	}

	mh := MountHandle{
		WorkspaceID:    wsID,
		EnvID:          ws.envID,
		WorktreePath:   absWorktree,
		RepoPath:       absWorktree,
		GitDir:         gitDir,
		GitCommonDir:   commonDir,
		PrivateGitDir:  privateGitDir,
		BaseSnapshotID: baseSnapID,
		BaseCommitOID:  baseCommitOID,
		BaseTreeOID:    baseTreeOID,
		ObjectFormat:   objectFormat,
		BoundPolicy:    boundPol,
		BoundSpecHash:  boundSpecHash,
		CreatedAt:      now,
	}
	return mh, recSnap.meta, nil
}

func inspectTreeMetadataInPrivateStore(ctx context.Context, privateGitDir, treeOID string) (files map[string]bool, symlinks map[string]string, allPaths []string, err error) {
	files = make(map[string]bool)
	symlinks = make(map[string]string)
	out, err := runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "ls-tree", "-r", "-z", treeOID)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) < 3 {
			continue
		}
		mode, oid := meta[0], meta[2]
		rel, nerr := NormalizeRelPath(string(rec[tab+1:]))
		if nerr != nil {
			continue
		}
		allPaths = append(allPaths, rel)
		if mode == "120000" {
			targetBytes, berr := runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "cat-file", "blob", oid)
			if berr != nil {
				return nil, nil, nil, berr
			}
			symlinks[rel] = string(targetBytes)
		} else {
			files[rel] = true
		}
	}
	sort.Strings(allPaths)
	return files, symlinks, allPaths, nil
}

// isUnbornHEAD returns true strictly when worktreePath is a valid git repository whose HEAD
// is a symbolic ref to a refs/heads/* branch that has zero commits yet (no loose ref file and
// no packed-refs entry) and whose object directory is intact. Any corruption (broken HEAD,
// existing ref pointing to a missing/corrupt commit object, unreadable/missing objects dir)
// returns false so legacy attach fails closed instead of silently treating corruption as empty.
func (s *GitWorktreeStore) isUnbornHEAD(ctx context.Context, worktreePath, gitDir, commonDir string) (bool, error) {
	symOut, symErr := s.runGit(ctx, worktreePath, nil, nil, "symbolic-ref", "--quiet", "HEAD")
	if symErr != nil {
		return false, symErr
	}
	symRef := strings.TrimSpace(string(symOut))
	if !strings.HasPrefix(symRef, "refs/heads/") || strings.Contains(symRef, "..") {
		return false, fmt.Errorf("HEAD symbolic ref %q is not a branch", symRef)
	}
	objInfo, oerr := os.Stat(filepath.Join(commonDir, "objects"))
	if oerr != nil || !objInfo.IsDir() {
		return false, fmt.Errorf("objects directory missing or unreadable: %v", oerr)
	}
	for _, base := range []string{gitDir, commonDir} {
		if strings.TrimSpace(base) == "" {
			continue
		}
		refFile := filepath.Join(base, filepath.FromSlash(symRef))
		if _, serr := os.Lstat(refFile); serr == nil {
			return false, fmt.Errorf("branch ref %q exists on disk but HEAD^{commit} failed", symRef)
		} else if !errors.Is(serr, os.ErrNotExist) {
			return false, fmt.Errorf("stat branch ref %q: %w", symRef, serr)
		}
	}
	if packedF, perr := os.Open(filepath.Join(commonDir, "packed-refs")); perr == nil {
		defer func() { _ = packedF.Close() }()
		sc := bufio.NewScanner(packedF)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "^") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == symRef {
				return false, fmt.Errorf("branch ref %q exists in packed-refs but HEAD^{commit} failed", symRef)
			}
		}
		if serr := sc.Err(); serr != nil {
			return false, fmt.Errorf("scan packed-refs: %w", serr)
		}
	} else if !errors.Is(perr, os.ErrNotExist) {
		return false, fmt.Errorf("open packed-refs: %w", perr)
	}
	return true, nil
}

// streamTreeObjectsToPrivateStore streams ONLY the tree and blob objects reachable from
// baseTreeOID from worktreePath directly into Zone 1's isolated bare privateGitDir via
// `git rev-list --objects --missing=allow-promisor <tree> | git pack-objects --stdout -q --missing=allow-promisor | git index-pack --stdin`.
// No commit history is transferred, no lazy network fetch is performed (GIT_NO_LAZY_FETCH=1),
// legacy zeroPaddedFilemode trees are accepted (no --strict), and no temporary bundle file or
// full-repo buffer is created.
func streamTreeObjectsToPrivateStore(ctx context.Context, worktreePath, privateGitDir, baseTreeOID string) error {
	pipeCtx, pipeCancel := context.WithCancel(ctx)
	defer pipeCancel()

	revCmd := newSanitizedGitCmd(pipeCtx, worktreePath, []string{"GIT_NO_LAZY_FETCH=1"}, false, "rev-list", "--objects", "--missing=allow-promisor", baseTreeOID)
	packCmd := newSanitizedGitCmd(pipeCtx, worktreePath, []string{"GIT_NO_LAZY_FETCH=1"}, false, "pack-objects", "--stdout", "-q", "--missing=allow-promisor")
	idxCmd := newSanitizedGitCmd(pipeCtx, "", []string{"GIT_DIR=" + privateGitDir, "GIT_NO_LAZY_FETCH=1"}, false, "index-pack", "--stdin")

	revOut, err := revCmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("rev-list stdout pipe: %w", err)
	}
	packCmd.Stdin = revOut
	packOut, err := packCmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("pack-objects stdout pipe: %w", err)
	}
	idxCmd.Stdin = packOut
	idxCmd.Stdout = io.Discard

	var revErrBuf, packErrBuf, idxErrBuf bytes.Buffer
	revCmd.Stderr = &revErrBuf
	packCmd.Stderr = &packErrBuf
	idxCmd.Stderr = &idxErrBuf

	if err := revCmd.Start(); err != nil {
		return fmt.Errorf("start git rev-list: %w", err)
	}
	if err := packCmd.Start(); err != nil {
		pipeCancel()
		_ = revCmd.Wait()
		return fmt.Errorf("start git pack-objects: %w", err)
	}
	if err := idxCmd.Start(); err != nil {
		pipeCancel()
		_ = packCmd.Wait()
		_ = revCmd.Wait()
		return fmt.Errorf("start git index-pack: %w", err)
	}

	var (
		wg                      sync.WaitGroup
		revErr, packErr, idxErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		packErr = packCmd.Wait()
		if packErr != nil {
			pipeCancel()
		}
	}()
	go func() {
		defer wg.Done()
		idxErr = idxCmd.Wait()
		if idxErr != nil {
			pipeCancel()
		}
	}()
	revErr = revCmd.Wait()
	if revErr != nil {
		pipeCancel()
	}
	wg.Wait()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if revErr != nil {
		return fmt.Errorf("git rev-list --objects %s: %w: %s", baseTreeOID, revErr, strings.TrimSpace(revErrBuf.String()))
	}
	if packErr != nil {
		return fmt.Errorf("git pack-objects: %w: %s", packErr, strings.TrimSpace(packErrBuf.String()))
	}
	if idxErr != nil {
		return fmt.Errorf("git index-pack: %w: %s", idxErr, strings.TrimSpace(idxErrBuf.String()))
	}
	return nil
}
