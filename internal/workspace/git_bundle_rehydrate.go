package workspace

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
)

const snapHistoryBundleFilename = ".yoke-snap.bundle"

// RehydrateReq restores a previously captured Zone 1 verified snapshot into a fresh
// remote sandbox (after idle sleep, daemon restart, TTL expiry, or sandbox loss)
// while preserving the original baseline snapshot for Layer 4 diff-gate and ExportGit.
type RehydrateReq struct {
	WorkspaceID   string                     `json:"workspace_id"`
	EnvID         string                     `json:"env_id,omitempty"`
	SnapshotID    string                     `json:"snapshot_id"`
	Executor      executor.WorkspaceExecutor `json:"-"`
	RemoteWorkDir string                     `json:"remote_work_dir,omitempty"`
	Policy        PathPolicy                 `json:"policy"`
	SpecHash      string                     `json:"spec_hash,omitempty"`
	Fence         LeaseFence                 `json:"fence,omitempty"`
}

type remoteGitHistoryMeta struct {
	HeadRef     string            `json:"head_ref,omitempty"`
	HeadOID     string            `json:"head_oid,omitempty"`
	HeadTreeOID string            `json:"head_tree_oid,omitempty"`
	BundleFile  string            `json:"bundle_file,omitempty"`
	HasBranches bool              `json:"has_branches,omitempty"`
	HasTags     bool              `json:"has_tags,omitempty"`
	Refs        map[string]string `json:"refs,omitempty"`
}

func cloneGitHistoryMeta(h *remoteGitHistoryMeta) *remoteGitHistoryMeta {
	if h == nil {
		return nil
	}
	cp := *h
	if len(h.Refs) > 0 {
		cp.Refs = make(map[string]string, len(h.Refs))
		maps.Copy(cp.Refs, h.Refs)
	}
	return &cp
}

type persistedGitInternalEntry struct {
	LogicalPath   string      `json:"logical_path"`
	Kind          string      `json:"kind"`
	Mode          fs.FileMode `json:"mode"`
	SHA256        string      `json:"sha256,omitempty"`
	SymlinkTarget string      `json:"symlink_target,omitempty"`
}

type persistedGitInternals struct {
	WorktreeGitDir string                               `json:"worktree_git_dir"`
	CommonGitDir   string                               `json:"common_git_dir"`
	Entries        map[string]persistedGitInternalEntry `json:"entries"`
	Digest         string                               `json:"digest"`
}

type persistedSnapshotRecord struct {
	Meta                    Snapshot               `json:"meta"`
	GitInternals            *persistedGitInternals `json:"git_internals,omitempty"`
	GitHistory              *remoteGitHistoryMeta  `json:"git_history,omitempty"`
	Symlinks                map[string]string      `json:"symlinks,omitempty"`
	Files                   map[string]bool        `json:"files,omitempty"`
	AllTreePaths            []string               `json:"all_tree_paths,omitempty"`
	ForbiddenGitPaths       map[string]string      `json:"forbidden_git_paths,omitempty"`
	ForbiddenBackslashPaths map[string]string      `json:"forbidden_backslash_paths,omitempty"`
	Pinned                  bool                   `json:"pinned,omitempty"`
}

type persistedWorkspaceManifest struct {
	WorkspaceID           string                               `json:"workspace_id"`
	EnvID                 string                               `json:"env_id,omitempty"`
	RepoPath              string                               `json:"repo_path"`
	WorktreePath          string                               `json:"worktree_path"`
	CanonicalWorktreePath string                               `json:"canonical_worktree_path"`
	WorktreeDev           uint64                               `json:"worktree_dev,omitempty"`
	RemoteWorkDir         string                               `json:"remote_work_dir"`
	GitDir                string                               `json:"git_dir"`
	GitCommonDir          string                               `json:"git_common_dir"`
	PrivateGitDir         string                               `json:"private_git_dir"`
	PrivateBaseCommitOID  string                               `json:"private_base_commit_oid"`
	ObjectFormat          string                               `json:"object_format,omitempty"`
	ManagedWorktree       bool                                 `json:"managed_worktree"`
	BoundPolicy           PathPolicy                           `json:"bound_policy"`
	BoundSpecHash         string                               `json:"bound_spec_hash,omitempty"`
	BoundSessionKey       string                               `json:"bound_session_key,omitempty"`
	IgnoreInternalDirs    []string                             `json:"ignore_internal_dirs,omitempty"`
	BaseSnapshotID        string                               `json:"base_snapshot_id"`
	LatestSnapshotID      string                               `json:"latest_snapshot_id"`
	ExportedGitEntries    map[string]persistedGitInternalEntry `json:"exported_git_entries,omitempty"`
	CreatedAt             time.Time                            `json:"created_at"`
	Snapshots             map[string]persistedSnapshotRecord   `json:"snapshots"`
}

// resetStaleWorkspaceBeforeMaterialize makes initial Materialize idempotent when a
// previous first-turn sandbox died before its first verified snapshot was captured.
func (b *GitBundleStore) resetStaleWorkspaceBeforeMaterialize(ctx context.Context, wsID, repoPath string) {
	wsID = strings.TrimSpace(wsID)
	if wsID == "" {
		return
	}
	if _, err := b.inner.getWorkspace(wsID); err == nil {
		_ = b.Cleanup(ctx, wsID)
	}
	if rootDir := strings.TrimSpace(b.cfg.ShadowRootDir); rootDir != "" {
		stalePath := filepath.Join(rootDir, wsID)
		if _, statErr := os.Lstat(stalePath); statErr == nil {
			if absRepo, aerr := filepath.Abs(strings.TrimSpace(repoPath)); aerr == nil && absRepo != "" {
				wtMu := repoWorktreeLock(absRepo)
				wtMu.Lock()
				_, _ = runGit(ctx, absRepo, nil, nil, "worktree", "remove", "--force", stalePath)
				_, _ = runGit(ctx, absRepo, nil, nil, "worktree", "prune")
				wtMu.Unlock()
			}
			_ = os.RemoveAll(stalePath)
		}
	}
}

// BindRemoteExecutor ensures workspaceID's persisted manifest is loaded and binds an
// active C2 WorkspaceExecutor so a newly elected leader can capture a recovery Snapshot
// from a re-attached remote sandbox before deciding its disposition.
func (b *GitBundleStore) BindRemoteExecutor(workspaceID, remoteWorkDir string, ex executor.WorkspaceExecutor) error {
	wsID := strings.TrimSpace(workspaceID)
	if wsID == "" {
		return fmt.Errorf("%w: workspace_id is required", ErrInvalidRequest)
	}
	if ex == nil {
		return fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	if err := b.ensureLoaded(wsID); err != nil {
		return err
	}
	wd := strings.TrimSpace(remoteWorkDir)
	if wd == "" {
		b.mu.RLock()
		if existing, ok := b.remotes[wsID]; ok && existing.remoteWorkDir != "" {
			wd = existing.remoteWorkDir
		} else if mwd := b.manifestWorkDirs[wsID]; mwd != "" {
			wd = mwd
		}
		b.mu.RUnlock()
	}
	if wd == "" {
		wd = strings.TrimSpace(b.cfg.RemoteWorkDir)
	}
	if wd == "" {
		wd = "."
	}
	b.mu.Lock()
	b.remotes[wsID] = &remoteWorkspaceRecord{
		exec:          ex,
		remoteWorkDir: wd,
	}
	b.mu.Unlock()
	return nil
}

// VerifySnapshot cryptographically verifies that snapshotID exists in workspaceID's
// Zone 1 private bare git store: the pinned ref refs/yoke/snapshots/<snapshotID> MUST
// resolve to a valid commit whose tree OID matches snapRec.meta.TreeOID, and EVERY
// reachable commit, tree, and blob object MUST exist and be readable on disk.
func (b *GitBundleStore) VerifySnapshot(ctx context.Context, workspaceID, snapshotID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	wsID := strings.TrimSpace(workspaceID)
	snapID := strings.TrimSpace(snapshotID)
	if wsID == "" || snapID == "" {
		return fmt.Errorf("%w: workspace_id and snapshot_id are required", ErrSnapshotNotFound)
	}
	if err := b.ensureLoaded(wsID); err != nil {
		return err
	}
	ws, err := b.inner.getWorkspace(wsID)
	if err != nil {
		return err
	}
	rec, err := b.inner.getSnapshot(wsID, snapID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(rec.meta.TreeOID) == "" {
		return fmt.Errorf("%w: snapshot %q has empty tree_oid", ErrSnapshotNotFound, snapID)
	}
	if strings.TrimSpace(ws.privateGitDir) == "" {
		return fmt.Errorf("%w: workspace %q missing private git store", ErrSnapshotNotFound, wsID)
	}
	info, serr := os.Stat(ws.privateGitDir)
	if serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			return fmt.Errorf("%w: private git store %q missing", ErrSnapshotNotFound, ws.privateGitDir)
		}
		return fmt.Errorf("stat private git store %q: %w", ws.privateGitDir, serr)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: private git store %q is not a directory", ErrSnapshotNotFound, ws.privateGitDir)
	}
	if err := verifyStoreObjectFormat(ctx, ws.privateGitDir, ws.objectFormat, false); err != nil {
		return err
	}
	if rec.meta.ObjectFormat != "" && rec.meta.ObjectFormat != ws.objectFormat {
		return fmt.Errorf("%w: snapshot %q format %q != workspace format %q",
			ErrObjectFormatMismatch, snapID, rec.meta.ObjectFormat, ws.objectFormat)
	}
	if !isValidHexOID(rec.meta.TreeOID, ws.objectFormat) {
		return fmt.Errorf("%w: snapshot %q tree_oid %q invalid for format %q",
			ErrObjectFormatMismatch, snapID, rec.meta.TreeOID, ws.objectFormat)
	}

	definiteMissing := func(err error) bool {
		return isGitDefiniteError(err,
			"needed a single revision",
			"not a valid object name",
			"unknown revision",
			"ambiguous argument",
			"not a git repository",
			"bad object",
			"missing",
			"corrupt",
			"not a valid",
		)
	}

	ref := snapshotRefName(snapID)
	commitOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		if definiteMissing(err) {
			return fmt.Errorf("%w: pinned snapshot ref %q missing or invalid: %v", ErrSnapshotNotFound, ref, err)
		}
		return fmt.Errorf("verify pinned snapshot ref %q: %w", ref, err)
	}
	commitOID := strings.TrimSpace(string(commitOut))
	treeOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "rev-parse", "--verify", commitOID+"^{tree}")
	if err != nil {
		if definiteMissing(err) {
			return fmt.Errorf("%w: pinned snapshot commit %q tree unreadable: %v", ErrSnapshotNotFound, commitOID, err)
		}
		return fmt.Errorf("verify pinned snapshot commit %q tree: %w", commitOID, err)
	}
	resolvedTree := strings.TrimSpace(string(treeOut))
	if resolvedTree != rec.meta.TreeOID {
		return fmt.Errorf("%w: pinned snapshot ref %q tree %s != recorded %s", ErrSnapshotNotFound, ref, resolvedTree, rec.meta.TreeOID)
	}
	if _, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "cat-file", "-e", resolvedTree+"^{tree}"); err != nil {
		if code, _, ok := isGitExitAnswer(err); ok && (code == 1 || definiteMissing(err)) {
			return fmt.Errorf("%w: snapshot tree object %s missing: %v", ErrSnapshotNotFound, resolvedTree, err)
		}
		return fmt.Errorf("check snapshot tree object %s: %w", resolvedTree, err)
	}

	// Fix #10 (round 2): verify full connectivity across ALL reachable commits, subtrees, and blobs!
	objListOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
		"rev-list", "--objects", "--no-object-names", commitOID)
	if err != nil {
		if definiteMissing(err) {
			return fmt.Errorf("%w: enumerate reachable snapshot objects for %q: %v", ErrSnapshotNotFound, ref, err)
		}
		return fmt.Errorf("enumerate reachable snapshot objects for %q: %w", ref, err)
	}
	if strings.TrimSpace(string(objListOut)) == "" {
		return fmt.Errorf("%w: snapshot %q resolved to zero reachable git objects", ErrSnapshotNotFound, snapID)
	}
	checkOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, objListOut,
		"cat-file", "--batch-check=%(objectname) %(objecttype)")
	if err != nil {
		if definiteMissing(err) {
			return fmt.Errorf("%w: verify snapshot object connectivity for %q: %v", ErrSnapshotNotFound, ref, err)
		}
		return fmt.Errorf("verify snapshot object connectivity for %q: %w", ref, err)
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

// HasSnapshot reports whether workspaceID has a cryptographically verified Zone 1
// snapshot record and git objects for snapshotID.
func (b *GitBundleStore) HasSnapshot(workspaceID, snapshotID string) bool {
	return b.VerifySnapshot(context.Background(), workspaceID, snapshotID) == nil
}

// PreparedRehydrate holds host-verified snapshot state and bundle artifacts prepared
// strictly BEFORE remote sandbox creation so missing snapshots, policy mismatches, or
// object-format errors never spin up a remote sandbox.
type PreparedRehydrate struct {
	WorkspaceID      string
	EnvID            string
	SnapshotID       string
	ObjectFormat     string
	remoteWorkDir    string
	ws               *workspaceRecord
	snapRec          *snapshotRecord
	baseSnap         *snapshotRecord
	hist             *remoteGitHistoryMeta
	rawHistoryBundle []byte
	treeBundleBytes  []byte
	treeBundleRef    string
}

// PrepareRehydrate performs all Zone 1 snapshot verification, policy/fence checks,
// object-format verification, and bundle preparation on the host without contacting
// any remote sandbox driver.
func (b *GitBundleStore) PrepareRehydrate(ctx context.Context, req RehydrateReq) (*PreparedRehydrate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", ErrInvalidRequest)
	}
	snapID := strings.TrimSpace(req.SnapshotID)
	if snapID == "" {
		return nil, fmt.Errorf("%w: snapshot_id is required for rehydrate", ErrInvalidRequest)
	}

	if err := b.VerifySnapshot(ctx, wsID, snapID); err != nil {
		return nil, err
	}
	ws, err := b.inner.getWorkspace(wsID)
	if err != nil {
		return nil, err
	}
	snapRec, err := b.inner.getSnapshot(wsID, snapID)
	if err != nil {
		return nil, err
	}
	baseSnap, err := b.inner.getSnapshot(wsID, ws.baseSnapshotID)
	if err != nil {
		return nil, err
	}

	if !req.Policy.IsZero() && !req.Policy.Equal(ws.boundPolicy) {
		return nil, fmt.Errorf("%w: rehydrate policy mismatch for workspace %q", ErrPolicyMismatch, wsID)
	}
	if sh := strings.TrimSpace(req.SpecHash); sh != "" && ws.boundSpecHash != "" && sh != ws.boundSpecHash {
		return nil, fmt.Errorf("%w: rehydrate spec_hash %q does not match bound %q", ErrPolicyMismatch, sh, ws.boundSpecHash)
	}
	if !req.Fence.IsZero() {
		if err := b.inner.validateFence(ctx, ws, req.Fence, true); err != nil {
			return nil, err
		}
	}

	remoteWorkDir := strings.TrimSpace(req.RemoteWorkDir)
	if remoteWorkDir == "" {
		b.mu.RLock()
		if existing, ok := b.remotes[wsID]; ok && existing.remoteWorkDir != "" {
			remoteWorkDir = existing.remoteWorkDir
		} else if mwd := b.manifestWorkDirs[wsID]; mwd != "" {
			remoteWorkDir = mwd
		}
		b.mu.RUnlock()
	}
	if remoteWorkDir == "" {
		remoteWorkDir = strings.TrimSpace(b.cfg.RemoteWorkDir)
	}
	if remoteWorkDir == "" {
		remoteWorkDir = "."
	}
	if remoteWorkDir != "." {
		normRemote, nerr := NormalizeRelPath(remoteWorkDir)
		if nerr != nil {
			return nil, fmt.Errorf("%w: invalid remote work_dir %q: %v", ErrUnsafeRestore, remoteWorkDir, nerr)
		}
		remoteWorkDir = normRemote
	}

	b.mu.RLock()
	hist := b.snapHistory[snapID]
	b.mu.RUnlock()

	var rawHistBundle []byte
	if hist != nil && strings.TrimSpace(hist.BundleFile) != "" && strings.TrimSpace(hist.HeadTreeOID) != "" {
		bundlePath := filepath.Join(ws.privateGitDir, hist.BundleFile)
		if rawBundle, rerr := os.ReadFile(bundlePath); rerr == nil && len(rawBundle) > 0 && int64(len(rawBundle)) <= b.cfg.MaxBundleBytes {
			if verr := verifyBundleObjectFormat(rawBundle, ws.objectFormat); verr != nil {
				return nil, fmt.Errorf("verify persisted history bundle for snapshot %s: %w", snapID, verr)
			}
			rawHistBundle = rawBundle
		}
	}

	var treeBundleBytes []byte
	var treeBundleRef string
	if rawHistBundle == nil {
		var berr error
		treeBundleBytes, treeBundleRef, berr = b.createSnapshotBundle(ctx, ws, snapRec)
		if berr != nil {
			return nil, fmt.Errorf("create rehydrate git bundle for snapshot %s: %w", snapID, berr)
		}
		if int64(len(treeBundleBytes)) > b.cfg.MaxBundleBytes {
			return nil, fmt.Errorf("rehydrate git bundle (%d bytes) exceeds max_bundle_bytes %d",
				len(treeBundleBytes), b.cfg.MaxBundleBytes)
		}
	}

	return &PreparedRehydrate{
		WorkspaceID:      wsID,
		EnvID:            strings.TrimSpace(req.EnvID),
		SnapshotID:       snapID,
		ObjectFormat:     ws.objectFormat,
		remoteWorkDir:    remoteWorkDir,
		ws:               ws,
		snapRec:          snapRec,
		baseSnap:         baseSnap,
		hist:             hist,
		rawHistoryBundle: rawHistBundle,
		treeBundleBytes:  treeBundleBytes,
		treeBundleRef:    treeBundleRef,
	}, nil
}

// ApplyPreparedRehydrate uploads and extracts a host-prepared rehydrate artifact into
// execClient, verifies the hydrated remote working tree matches Zone 1's snapshot tree OID
// byte-for-byte, and rebinds the active remote executor.
func (b *GitBundleStore) ApplyPreparedRehydrate(
	ctx context.Context,
	prep *PreparedRehydrate,
	execClient executor.WorkspaceExecutor,
) (MountHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if prep == nil || prep.ws == nil || prep.snapRec == nil || prep.baseSnap == nil {
		return MountHandle{}, fmt.Errorf("%w: nil PreparedRehydrate", ErrInvalidRequest)
	}
	if execClient == nil {
		return MountHandle{}, fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	if err := checkGitWorkspaceSupported(execClient); err != nil {
		return MountHandle{}, err
	}

	wsID := prep.WorkspaceID
	snapID := prep.SnapshotID
	ws := prep.ws
	snapRec := prep.snapRec
	baseSnap := prep.baseSnap
	remoteWorkDir := prep.remoteWorkDir

	usedHistory := false
	usedDirectNoGit := false
	var rehydrateWarnings []string
	if prep.hist != nil && len(prep.rawHistoryBundle) > 0 {
		if herr := b.rehydrateFromGitHistory(ctx, ws, snapRec, prep.hist, prep.rawHistoryBundle, execClient, remoteWorkDir); herr != nil {
			if errors.Is(herr, ErrObjectFormatMismatch) {
				return MountHandle{}, herr
			}
			// Bug A: never wedge wake permanently on a failing history rehydrate (e.g. gitlink/nested repo
			// or a sandbox image whose git binary is too old for sha256); clean remoteWorkDir and fall back
			// cleanly to verified tree-only rehydrate with a recorded warning.
			warnMsg := fmt.Sprintf("git history rehydrate failed for snapshot %s (%v); fell back to tree-only rehydrate", snapID, herr)
			rehydrateWarnings = append(rehydrateWarnings, warnMsg)
			_, _ = execClient.Exec(ctx, executor.ExecReq{
				Cwd:  remoteWorkDir,
				Argv: []string{"/bin/sh", "-c", "find . -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +"},
			})
			if b.cfg.EventSink != nil {
				b.cfg.EventSink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     b.inner.now(),
					Layer:         adapter.LayerWorkspace,
					Type:          "workspace.rehydrate_history_fallback",
					Trusted:       true,
					Payload: map[string]any{
						"workspace_id": wsID,
						"snapshot_id":  snapID,
						"warning":      warnMsg,
						"error":        herr.Error(),
					},
				})
			}
		} else {
			usedHistory = true
		}
	}

	if !usedHistory {
		gitVerErr := checkRemoteGitSupportsFormat(ctx, execClient, remoteWorkDir, ws.objectFormat)
		if errors.Is(gitVerErr, ErrGitVersionUnsupported) {
			warnMsg := fmt.Sprintf("remote sandbox git cannot handle %s (%v); materialized verified snapshot %s tree directly",
				ws.objectFormat, gitVerErr, snapID)
			if len(rehydrateWarnings) == 0 {
				rehydrateWarnings = append(rehydrateWarnings, warnMsg)
				if b.cfg.EventSink != nil {
					b.cfg.EventSink.EmitEvent(adapter.Event{
						SchemaVersion: adapter.SchemaVersionC6,
						Timestamp:     b.inner.now(),
						Layer:         adapter.LayerWorkspace,
						Type:          "workspace.rehydrate_history_fallback",
						Trusted:       true,
						Payload: map[string]any{
							"workspace_id": wsID,
							"snapshot_id":  snapID,
							"warning":      warnMsg,
							"error":        gitVerErr.Error(),
						},
					})
				}
			}
			if derr := b.materializeSnapshotTreeDirectRemote(ctx, ws, snapRec, execClient, remoteWorkDir); derr != nil {
				return MountHandle{}, fmt.Errorf("direct tree-only rehydrate for snapshot %s: %w", snapID, derr)
			}
			usedDirectNoGit = true
		} else if gitVerErr != nil {
			return MountHandle{}, gitVerErr
		} else {
			bundleBytes := prep.treeBundleBytes
			bundleFetchRef := prep.treeBundleRef
			if len(bundleBytes) == 0 {
				var berr error
				bundleBytes, bundleFetchRef, berr = b.createSnapshotBundle(ctx, ws, snapRec)
				if berr != nil {
					return MountHandle{}, fmt.Errorf("create rehydrate git bundle for snapshot %s: %w", snapID, berr)
				}
				if int64(len(bundleBytes)) > b.cfg.MaxBundleBytes {
					return MountHandle{}, fmt.Errorf("rehydrate git bundle (%d bytes) exceeds max_bundle_bytes %d",
						len(bundleBytes), b.cfg.MaxBundleBytes)
				}
			}
			sum := sha256.Sum256(bundleBytes)
			bundleSHA := hex.EncodeToString(sum[:])

			bundleDest := hydrateBundleFilename
			if remoteWorkDir != "." {
				bundleDest = path.Join(remoteWorkDir, hydrateBundleFilename)
			}
			if _, err := execClient.Upload(ctx, executor.UploadReq{
				DestPath: bundleDest,
				Data:     bundleBytes,
				Mode:     0o600,
				SHA256:   bundleSHA,
				IsBundle: true,
			}); err != nil {
				return MountHandle{}, fmt.Errorf("upload rehydrate git bundle to remote sandbox: %w", err)
			}
			if err := extractHydrateBundleRemote(ctx, execClient, remoteWorkDir, bundleFetchRef, ws.objectFormat); err != nil {
				_, _ = execClient.Exec(context.Background(), executor.ExecReq{
					Cwd:  remoteWorkDir,
					Argv: []string{"rm", "-f", hydrateBundleFilename},
				})
				return MountHandle{}, fmt.Errorf("extract rehydrate git bundle in remote sandbox: %w", err)
			}
		}
	}

	ws.allowAbsentRemoteGitDir = usedDirectNoGit
	remoteCaptured, remoteInternals, err := b.captureRemoteTreeIncremental(ctx, ws, execClient, remoteWorkDir)
	if err != nil {
		return MountHandle{}, fmt.Errorf("verify rehydrated remote snapshot: %w", err)
	}
	if usedDirectNoGit {
		if len(remoteInternals.Entries) > 0 {
			return MountHandle{}, fmt.Errorf("%w: direct tree-only rehydrated remote workspace unexpectedly contains .git entries", ErrUnsafeRestore)
		}
	} else {
		if dotGitEnt, ok := remoteInternals.Entries["remote:.git"]; !ok || dotGitEnt.Kind != "dir" {
			return MountHandle{}, fmt.Errorf("%w: rehydrated remote workspace missing .git directory entry", ErrUnsafeRestore)
		}
		if headEnt, ok := remoteInternals.Entries["remote:.git/HEAD"]; !ok || headEnt.Kind != "file" {
			return MountHandle{}, fmt.Errorf("%w: rehydrated remote workspace missing .git/HEAD file entry", ErrUnsafeRestore)
		}
		if cfgEnt, ok := remoteInternals.Entries["remote:.git/config"]; !ok || cfgEnt.Kind != "file" {
			return MountHandle{}, fmt.Errorf("%w: rehydrated remote workspace missing .git/config file entry", ErrUnsafeRestore)
		}
	}
	if len(remoteCaptured.forbiddenGitPaths) > 0 || len(remoteCaptured.forbiddenBackslashPaths) > 0 {
		return MountHandle{}, fmt.Errorf("%w: rehydrated remote workspace contains forbidden paths", ErrUnsafeRestore)
	}
	if remoteCaptured.treeOID != snapRec.meta.TreeOID {
		return MountHandle{}, fmt.Errorf("%w: rehydrated remote tree OID %s does not match Zone 1 snapshot %s (%s)",
			ErrUnsafeRestore, remoteCaptured.treeOID, snapID, snapRec.meta.TreeOID)
	}

	// Only rebase the expected `.git/` internals baseline to the new sandbox's clean `.git/`
	// when the rehydrated snapshot itself had ZERO prior `.git/` tampering violations.
	// This ensures sleep/restart can NEVER launder a prior `.git/` tampering attack.
	b.inner.mu.RLock()
	baseGitInternals := baseSnap.gitInternals
	snapGitInternals := snapRec.gitInternals
	var allowedExported map[string]gitInternalEntry
	if len(ws.exportedGitEntries) > 0 {
		allowedExported = make(map[string]gitInternalEntry, len(ws.exportedGitEntries))
		for k, v := range ws.exportedGitEntries {
			allowedExported[k] = v
		}
	}
	b.inner.mu.RUnlock()
	priorGitViols, gerr := diffGitInternals(baseGitInternals, snapGitInternals, allowedExported)
	if gerr == nil && len(priorGitViols) == 0 {
		b.inner.mu.Lock()
		baseSnap.gitInternals = remoteInternals
		baseSnap.meta.GitInternalsHash = remoteInternals.Digest
		snapRec.gitInternals = remoteInternals
		snapRec.meta.GitInternalsHash = remoteInternals.Digest
		// Also rebase any other clean historical snapshot belonging to this workspace
		// (e.g., a pre-rewind snapshot taken in the prior sandbox) whose `.git/`
		// internals had ZERO violations relative to the previous baseline, so that
		// rewinding or undoing back to it after a rehydrate does not falsely flag the
		// fresh sandbox's synthetic `.git/HEAD` commit OID as tampering. Any snapshot
		// with prior `.git/` violations is NEVER rebased so tampering cannot be laundered.
		for _, other := range b.inner.snapshots {
			if other == nil || other == baseSnap || other == snapRec || other.meta.WorkspaceID != wsID {
				continue
			}
			if other.gitInternals == nil {
				continue
			}
			if otherViols, oerr := diffGitInternals(baseGitInternals, other.gitInternals, allowedExported); oerr == nil && len(otherViols) == 0 {
				other.gitInternals = remoteInternals
				other.meta.GitInternalsHash = remoteInternals.Digest
			}
		}
		b.inner.mu.Unlock()
	}

	b.mu.Lock()
	b.remotes[wsID] = &remoteWorkspaceRecord{
		exec:          execClient,
		remoteWorkDir: remoteWorkDir,
	}
	b.mu.Unlock()

	if b.persistsSnapshots() {
		if perr := b.saveWorkspaceManifest(wsID, remoteWorkDir); perr != nil {
			return MountHandle{}, fmt.Errorf("persist rehydrated workspace manifest: %w", perr)
		}
	}

	return MountHandle{
		WorkspaceID:    ws.id,
		EnvID:          prep.EnvID,
		WorktreePath:   remoteWorkDir,
		RepoPath:       ws.repoPath,
		GitDir:         ws.gitDir,
		GitCommonDir:   ws.gitCommonDir,
		PrivateGitDir:  ws.privateGitDir,
		BaseSnapshotID: ws.baseSnapshotID,
		BaseCommitOID:  baseSnap.meta.CommitOID,
		BaseTreeOID:    baseSnap.meta.TreeOID,
		ObjectFormat:   ws.objectFormat,
		BoundPolicy:    ws.boundPolicy,
		BoundSpecHash:  ws.boundSpecHash,
		CreatedAt:      ws.createdAt,
		Warnings:       rehydrateWarnings,
	}, nil
}

// OverwritePreparedRehydrate wipes the existing remote working directory on a
// kept sandbox (leaving HOME and the rest of the sandbox filesystem intact) and
// materializes the host-verified snapshot into it via ApplyPreparedRehydrate.
// Used on opt-in unclean-shutdown recovery (proposal I4) so any post-snapshot
// workspace writes are guaranteed removed before verification and execution.
func (b *GitBundleStore) OverwritePreparedRehydrate(
	ctx context.Context,
	prep *PreparedRehydrate,
	execClient executor.WorkspaceExecutor,
) (MountHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if prep == nil || prep.ws == nil || prep.snapRec == nil || prep.baseSnap == nil {
		return MountHandle{}, fmt.Errorf("%w: nil PreparedRehydrate", ErrInvalidRequest)
	}
	if execClient == nil {
		return MountHandle{}, fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	remoteWorkDir := prep.remoteWorkDir
	if remoteWorkDir == "" {
		remoteWorkDir = "."
	}
	resp, err := execClient.Exec(ctx, executor.ExecReq{
		Cwd: remoteWorkDir,
		Argv: []string{
			"/bin/sh", "-c",
			"chmod -R u+rwx . 2>/dev/null || true; find . -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +",
		},
	})
	if err != nil {
		return MountHandle{}, fmt.Errorf("clean remote workspace %q before overwrite: %w", remoteWorkDir, err)
	}
	if resp.ExitCode != 0 {
		return MountHandle{}, fmt.Errorf("clean remote workspace %q before overwrite exited %d: %s",
			remoteWorkDir, resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
	}
	return b.ApplyPreparedRehydrate(ctx, prep, execClient)
}

// Rehydrate hydrates a fresh remote sandbox from a verified Zone 1 snapshot captured
// on an earlier turn, preserving git commits/branches and uncommitted/untracked working-tree
// state when git history was captured, verifies the hydrated remote tree matches the
// Zone 1 snapshot tree OID byte-for-byte, and rebinds the active remote executor.
func (b *GitBundleStore) Rehydrate(ctx context.Context, req RehydrateReq) (MountHandle, error) {
	prep, err := b.PrepareRehydrate(ctx, req)
	if err != nil {
		return MountHandle{}, err
	}
	execClient := req.Executor
	if execClient == nil {
		execClient, err = b.resolveExecutor(ctx, prep.WorkspaceID, prep.EnvID)
		if err != nil {
			return MountHandle{}, err
		}
	}
	return b.ApplyPreparedRehydrate(ctx, prep, execClient)
}

// materializeSnapshotTreeDirectRemote writes a verified Zone 1 snapshot tree directly
// into remoteWorkDir via C2 Write/Exec without running `git init --object-format=...`
// inside the sandbox. Used ONLY when the remote sandbox image's git binary is too old
// (< 2.29) to handle a sha256 workspace, ensuring rehydrate never wedges and never
// converts Zone 1's sha256 objects to sha1.
func (b *GitBundleStore) materializeSnapshotTreeDirectRemote(
	ctx context.Context,
	ws *workspaceRecord,
	snapRec *snapshotRecord,
	ex executor.WorkspaceExecutor,
	remoteWorkDir string,
) error {
	preCheck, cerr := ex.Exec(ctx, executor.ExecReq{
		Cwd:  remoteWorkDir,
		Argv: []string{"/bin/sh", "-c", "if [ -e .git ] || [ -L .git ]; then exit 42; fi"},
	})
	if cerr != nil {
		return fmt.Errorf("verify clean remote target directory: %w", cerr)
	}
	if preCheck.ExitCode == 42 {
		return fmt.Errorf("%w: remote target directory %q already contains .git", ErrUnsafeRestore, remoteWorkDir)
	}
	if preCheck.ExitCode != 0 {
		return fmt.Errorf("verify clean remote target directory exited %d", preCheck.ExitCode)
	}

	lsOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "ls-tree", "-r", "-z", snapRec.meta.TreeOID)
	if err != nil {
		return fmt.Errorf("list Zone 1 snapshot tree %s: %w", snapRec.meta.TreeOID, err)
	}

	var entries []treeCheckoutEntry
	for _, rec := range bytes.Split(lsOut, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			return fmt.Errorf("%w: malformed ls-tree record", ErrUnsafeRestore)
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) < 3 {
			return fmt.Errorf("%w: malformed ls-tree metadata", ErrUnsafeRestore)
		}
		normRel, nerr := NormalizeRelPath(string(rec[tab+1:]))
		if nerr != nil {
			return fmt.Errorf("%w: unsafe snapshot path: %v", ErrUnsafeRestore, nerr)
		}
		entries = append(entries, treeCheckoutEntry{
			mode: meta[0],
			kind: meta[1],
			oid:  meta[2],
			path: normRel,
		})
	}

	if len(entries) > 0 {
		// Stream blobs directly from `git cat-file --batch` one entry at a time (never buffering
		// all blobs into memory) and enforce MaxDownloadBytes cumulative cap.
		cmdArgs := []string{
			"-c", "core.fsmonitor=false",
			"-c", "core.hooksPath=/dev/null",
			"-c", "core.pager=cat",
			"-c", "core.sshCommand=false",
			"-c", "core.alternateRefsCommand=false",
			"-c", "core.gitProxy=false",
			"-c", "protocol.ext.allow=never",
			"-c", "advice.graftFileDeprecated=false",
			"cat-file", "--batch",
		}
		cmd := exec.CommandContext(ctx, "git", cmdArgs...)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_DIR=" + ws.privateGitDir,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_GRAFT_FILE=/dev/null",
			"GIT_NO_REPLACE_OBJECTS=1",
			"GIT_TERMINAL_PROMPT=0",
			"LANG=C",
			"LC_ALL=C",
			"LANGUAGE=C",
		}
		if tmp := os.Getenv("TMPDIR"); tmp != "" {
			cmd.Env = append(cmd.Env, "TMPDIR="+tmp)
		}
		stdinPipe, perr := cmd.StdinPipe()
		if perr != nil {
			return fmt.Errorf("open cat-file stdin pipe: %w", perr)
		}
		stdoutPipe, perr := cmd.StdoutPipe()
		if perr != nil {
			_ = stdinPipe.Close()
			return fmt.Errorf("open cat-file stdout pipe: %w", perr)
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf
		if serr := cmd.Start(); serr != nil {
			_ = stdinPipe.Close()
			return fmt.Errorf("start cat-file --batch: %w", serr)
		}
		writeErrCh := make(chan error, 1)
		go func() {
			bw := bufio.NewWriter(stdinPipe)
			var werr error
			for _, ent := range entries {
				if _, werr = bw.WriteString(ent.oid + "\n"); werr != nil {
					break
				}
			}
			if werr == nil {
				werr = bw.Flush()
			}
			_ = stdinPipe.Close()
			writeErrCh <- werr
		}()

		br := bufio.NewReader(stdoutPipe)
		var totalBytes int64
		maxBytes := b.cfg.MaxDownloadBytes
		var streamErr error
		for _, ent := range entries {
			hdrLine, rerr := br.ReadString('\n')
			if rerr != nil {
				streamErr = fmt.Errorf("read cat-file header for %q: %w", ent.path, rerr)
				break
			}
			fields := strings.Fields(strings.TrimRight(hdrLine, "\r\n"))
			if len(fields) != 3 || fields[1] != "blob" {
				streamErr = fmt.Errorf("unexpected cat-file header %q for %q", strings.TrimSpace(hdrLine), ent.path)
				break
			}
			sz, serr := strconv.ParseInt(fields[2], 10, 64)
			if serr != nil || sz < 0 {
				streamErr = fmt.Errorf("invalid blob size %q for %q", fields[2], ent.path)
				break
			}
			totalBytes += sz
			if maxBytes > 0 && totalBytes > maxBytes {
				streamErr = fmt.Errorf("direct tree-only rehydrate payload (%d bytes) exceeds max_download_bytes %d", totalBytes, maxBytes)
				break
			}
			data := make([]byte, sz)
			if _, rerr := io.ReadFull(br, data); rerr != nil {
				streamErr = fmt.Errorf("read blob payload for %q: %w", ent.path, rerr)
				break
			}
			if nl, rerr := br.ReadByte(); rerr != nil || nl != '\n' {
				streamErr = fmt.Errorf("expected trailing newline after blob %q", ent.path)
				break
			}

			if ent.mode == "120000" {
				resp, lerr := ex.Exec(ctx, executor.ExecReq{
					Cwd:  remoteWorkDir,
					Argv: []string{"/bin/sh", "-c", `mkdir -p "$(dirname "$2")" && rm -rf "$2" && ln -s "$1" "$2"`, "_", string(data), ent.path},
				})
				if lerr != nil || resp.ExitCode != 0 {
					streamErr = fmt.Errorf("restore symlink %q: exit=%d err=%v", ent.path, resp.ExitCode, lerr)
					break
				}
				continue
			}

			writePath := ent.path
			if remoteWorkDir != "" && remoteWorkDir != "." {
				writePath = path.Join(remoteWorkDir, ent.path)
			}
			var mode uint32 = 0o644
			if ent.mode == "100755" {
				mode = 0o755
			}
			if _, werr := ex.Write(ctx, executor.WriteReq{
				Path:       writePath,
				Data:       data,
				Mode:       mode,
				CreateDirs: true,
			}); werr != nil {
				streamErr = fmt.Errorf("write snapshot file %q: %w", ent.path, werr)
				break
			}
		}
		if streamErr != nil {
			_ = stdoutPipe.Close()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
			<-writeErrCh
			return streamErr
		}
		if werr := <-writeErrCh; werr != nil {
			_ = cmd.Wait()
			return fmt.Errorf("feed cat-file --batch stdin: %w", werr)
		}
		if werr := cmd.Wait(); werr != nil {
			return fmt.Errorf("git cat-file --batch failed: %w: %s", werr, strings.TrimSpace(stderrBuf.String()))
		}
	}

	// Do NOT synthesize a fake `.git/` directory (without objects/refs, every git command in
	// the sandbox would fail). Leaving `.git` absent keeps the workspace clean while Zone 1's
	// sha256 object store remains the authoritative snapshot, diff, and export engine.
	return nil
}

var hardenedRemoteGitFlags = []string{
	"git",
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "core.fileMode=true",
	"-c", "core.symlinks=true",
	"-c", "core.autocrlf=false",
	"-c", "core.quotePath=false",
	"-c", "submodule.recurse=false",
	"-c", "filter.lfs.smudge=",
	"-c", "filter.lfs.process=",
	"-c", "protocol.ext.allow=never",
}

var hardenedRemoteGitEnv = map[string]string{
	"GIT_CONFIG_NOSYSTEM":    "1",
	"GIT_CONFIG_GLOBAL":      "/dev/null",
	"GIT_NO_REPLACE_OBJECTS": "1",
	"GIT_GRAFT_FILE":         "/dev/null",
	"GIT_TERMINAL_PROMPT":    "0",
	"LC_ALL":                 "C",
	"LANG":                   "C",
	"LANGUAGE":               "C",
}

const (
	hydrateBaseRefName   = "refs/yoke/hydrate-base"
	maxKnownCommitTips   = 64
	snapRefsPrefix       = "refs/yoke/snap-refs/"
	remoteRefQueryScript = `set -e
GIT_HARDENED="git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.fileMode=true -c core.symlinks=true -c core.autocrlf=false -c core.quotePath=false -c submodule.recurse=false -c filter.lfs.smudge= -c filter.lfs.process= -c protocol.ext.allow=never"
HEAD_OID=$($GIT_HARDENED rev-parse --verify "HEAD^{commit}")
SYM_REF=$($GIT_HARDENED symbolic-ref -q HEAD || true)
printf 'HEAD_OID %s\nSYM_REF %s\n' "$HEAD_OID" "$SYM_REF"
$GIT_HARDENED for-each-ref --format='%(objectname) %(objecttype) %(refname)' refs/heads refs/tags
`
)

// importHydrateBundleIntoPrivateStore fetches the host-generated baseline hydrate bundle
// into ws.privateGitDir under refs/yoke/hydrate-base so Zone 1 already holds the remote
// baseline commits and subsequent unchanged snapshots transfer 0 history bundle bytes.
func (b *GitBundleStore) importHydrateBundleIntoPrivateStore(ctx context.Context, ws *workspaceRecord, bundleBytes []byte, bundleFetchRef string) {
	if ws == nil || strings.TrimSpace(ws.privateGitDir) == "" || len(bundleBytes) == 0 || strings.TrimSpace(bundleFetchRef) == "" {
		return
	}
	tmpDir, err := os.MkdirTemp("", "yoke-hydrate-seed-*")
	if err != nil {
		return
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	bndPath := filepath.Join(tmpDir, "hydrate.bundle")
	if err := os.WriteFile(bndPath, bundleBytes, 0o600); err != nil {
		return
	}
	ws.exportMu.Lock()
	defer ws.exportMu.Unlock()
	_, _ = runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
		"fetch", "-q", bndPath, bundleFetchRef+":"+hydrateBaseRefName)
}

type remoteRefInfo struct {
	oid     string
	objType string
	name    string
}

func (b *GitBundleStore) queryRemoteGitRefs(
	ctx context.Context,
	ws *workspaceRecord,
	rws *remoteWorkspaceRecord,
) (headOID, headRef string, refs []remoteRefInfo, err error) {
	resp, err := rws.exec.Exec(ctx, executor.ExecReq{
		Cwd:  rws.remoteWorkDir,
		Argv: []string{"/bin/sh", "-c", remoteRefQueryScript},
		Env:  hardenedRemoteGitEnv,
	})
	if err != nil {
		return "", "", nil, err
	}
	if resp.ExitCode != 0 {
		return "", "", nil, fmt.Errorf("remote git ref query exited %d: %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
	}
	for _, rawLine := range strings.Split(strings.TrimSpace(resp.Stdout), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "HEAD_OID "):
			oid := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "HEAD_OID ")))
			if isValidHexOID(oid, ws.objectFormat) {
				headOID = oid
			}
		case strings.HasPrefix(line, "SYM_REF "):
			sym := strings.TrimSpace(strings.TrimPrefix(line, "SYM_REF "))
			if strings.HasPrefix(sym, "refs/heads/") {
				if _, cerr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "check-ref-format", sym); cerr == nil {
					headRef = sym
				}
			}
		default:
			fields := strings.Fields(line)
			if len(fields) != 3 {
				continue
			}
			oid := strings.ToLower(strings.TrimSpace(fields[0]))
			otype := strings.TrimSpace(fields[1])
			rname := strings.TrimSpace(fields[2])
			if !isValidHexOID(oid, ws.objectFormat) {
				return "", "", nil, fmt.Errorf("invalid remote ref OID %q for %q", oid, rname)
			}
			if !strings.HasPrefix(rname, "refs/heads/") && !strings.HasPrefix(rname, "refs/tags/") {
				return "", "", nil, fmt.Errorf("unexpected remote ref %q", rname)
			}
			if _, cerr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "check-ref-format", rname); cerr != nil {
				return "", "", nil, fmt.Errorf("invalid remote ref name %q: %w", rname, cerr)
			}
			refs = append(refs, remoteRefInfo{oid: oid, objType: otype, name: rname})
		}
	}
	if headOID == "" {
		return "", "", nil, fmt.Errorf("remote git ref query returned no valid HEAD commit OID")
	}
	return headOID, headRef, refs, nil
}

// collectKnownCommitTips returns up to maxTips unique verified commit OIDs already
// present in ws.privateGitDir (from baseline + prior history refs) so the host decides
// what is known when requesting a thin `--not` git bundle (Constraint #5).
func collectKnownCommitTips(ctx context.Context, privateGitDir, objectFormat string, maxTips int) []string {
	out, err := runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil,
		"for-each-ref",
		"--sort=-committerdate",
		"--format=%(objecttype) %(objectname)",
		hydrateBaseRefName,
		"refs/yoke/snap-head",
		"refs/yoke/snap-refs",
	)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var tips []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 2 || fields[0] != "commit" {
			continue
		}
		oid := strings.ToLower(fields[1])
		if !isValidHexOID(oid, objectFormat) || seen[oid] {
			continue
		}
		seen[oid] = true
		tips = append(tips, oid)
		if maxTips > 0 && len(tips) >= maxTips {
			break
		}
	}
	return tips
}

// verifyHistoryTipsReachableFromWorkspaceRefs checks that every remote history tip
// (headOID and all remoteRefs) is reachable from THIS workspace's own history refs
// (refs/yoke/hydrate-base, refs/yoke/snap-head/*, refs/yoke/snap-refs/*) inside
// privateGitDir, rejecting unpinned loose objects or objects only referenced elsewhere.
func verifyHistoryTipsReachableFromWorkspaceRefs(
	ctx context.Context,
	privateGitDir, objectFormat, headOID string,
	remoteRefs []remoteRefInfo,
	present map[string]string,
) bool {
	out, err := runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil,
		"for-each-ref",
		"--format=%(objectname) %(objecttype) %(refname)",
		hydrateBaseRefName,
		"refs/yoke/snap-head",
		"refs/yoke/snap-refs",
	)
	if err != nil {
		return false
	}

	var wsRefs []string
	wsTagOIDs := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 3 {
			continue
		}
		oid := strings.ToLower(fields[0])
		otype := fields[1]
		refname := fields[2]
		if !isValidHexOID(oid, objectFormat) {
			continue
		}
		wsRefs = append(wsRefs, refname)
		if otype == "tag" {
			wsTagOIDs[oid] = true
		}
	}
	if len(wsRefs) == 0 {
		return false
	}

	seenCommit := make(map[string]bool, len(remoteRefs)+1)
	commitTips := make([]string, 0, len(remoteRefs)+1)
	addCommit := func(oid string) {
		norm := strings.ToLower(strings.TrimSpace(oid))
		if norm != "" && !seenCommit[norm] {
			seenCommit[norm] = true
			commitTips = append(commitTips, norm)
		}
	}
	addCommit(headOID)

	for _, rf := range remoteRefs {
		switch present[rf.oid] {
		case "commit":
			addCommit(rf.oid)
		case "tag":
			if !wsTagOIDs[rf.oid] {
				return false
			}
			peeled, perr := runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil,
				"rev-parse", "--verify", rf.oid+"^{commit}")
			if perr != nil {
				return false
			}
			peeledOID := strings.ToLower(strings.TrimSpace(string(peeled)))
			if !isValidHexOID(peeledOID, objectFormat) {
				return false
			}
			addCommit(peeledOID)
		default:
			return false
		}
	}

	var stdinBuf bytes.Buffer
	for _, tip := range commitTips {
		stdinBuf.WriteString(tip)
		stdinBuf.WriteByte('\n')
	}
	stdinBuf.WriteString("--not\n")
	for _, ref := range wsRefs {
		stdinBuf.WriteString(ref)
		stdinBuf.WriteByte('\n')
	}

	revOut, rerr := runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, stdinBuf.Bytes(),
		"rev-list", "--max-count=1", "--stdin")
	if rerr != nil {
		return false
	}
	return strings.TrimSpace(string(revOut)) == ""
}

func sameRefMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// materializeSelfContainedHistoryBundle writes a verified self-contained rehydrate bundle
// (`yoke-snap-<snapID>.bundle`) strictly locally on the Zone 1 host from objects already
// verified in ws.privateGitDir, without mutating any standard refs in ws.privateGitDir.
func (b *GitBundleStore) materializeSelfContainedHistoryBundle(
	ctx context.Context,
	ws *workspaceRecord,
	snapID, headOID string,
	refMap map[string]string,
) (string, error) {
	bundleFile := "yoke-snap-" + snapID + ".bundle"
	bundlePath := filepath.Join(ws.privateGitDir, bundleFile)

	// Fast path: if a previously persisted verified snapshot for this workspace has the
	// exact same HEAD OID and refs map AND its bundle file is still on disk, copy it locally.
	b.mu.RLock()
	var reusablePath string
	for _, prev := range b.snapHistory {
		if prev == nil || prev.BundleFile == "" || prev.HeadOID != headOID {
			continue
		}
		if len(prev.Refs) == len(refMap) && sameRefMap(prev.Refs, refMap) {
			cand := filepath.Join(ws.privateGitDir, prev.BundleFile)
			if info, serr := os.Stat(cand); serr == nil && info.Size() > 0 && info.Size() <= b.cfg.MaxBundleBytes {
				reusablePath = cand
				break
			}
		}
	}
	b.mu.RUnlock()

	if reusablePath != "" {
		if raw, rerr := os.ReadFile(reusablePath); rerr == nil && len(raw) > 0 && int64(len(raw)) <= b.cfg.MaxBundleBytes {
			if verr := verifyBundleObjectFormat(raw, ws.objectFormat); verr == nil && verifyBundleHasNoPrerequisites(raw) == nil {
				if werr := os.WriteFile(bundlePath, raw, 0o600); werr == nil {
					return bundleFile, nil
				}
			}
		}
	}

	tmpDir, err := os.MkdirTemp("", "yoke-hist-stage-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	initFmtArgs, err := gitInitObjectFormatArgs(ws.objectFormat)
	if err != nil {
		return "", err
	}
	initArgs := append([]string{"init", "--bare", "-q", "--template="}, initFmtArgs...)
	initArgs = append(initArgs, tmpDir)
	if _, err := runGit(ctx, "", nil, nil, initArgs...); err != nil {
		return "", fmt.Errorf("init local history staging repo: %w", err)
	}
	altPath := filepath.Join(tmpDir, "objects", "info", "alternates")
	if err := os.MkdirAll(filepath.Dir(altPath), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(altPath, []byte(filepath.Join(ws.privateGitDir, "objects")+"\n"), 0o600); err != nil {
		return "", err
	}

	stageEnv := []string{"GIT_DIR=" + tmpDir}
	if _, err := runGit(ctx, "", stageEnv, nil, "update-ref", "--no-deref", "HEAD", headOID); err != nil {
		return "", fmt.Errorf("stage HEAD %s: %w", headOID, err)
	}
	refNames := make([]string, 0, len(refMap))
	for rn := range refMap {
		refNames = append(refNames, rn)
	}
	sort.Strings(refNames)
	for _, rn := range refNames {
		if _, err := runGit(ctx, "", stageEnv, nil, "update-ref", "--no-deref", rn, refMap[rn]); err != nil {
			return "", fmt.Errorf("stage ref %s: %w", rn, err)
		}
	}

	tmpBundle := filepath.Join(tmpDir, "out.bundle")
	if _, err := runGit(ctx, "", stageEnv, nil, "bundle", "create", tmpBundle, "--branches", "--tags", "HEAD"); err != nil {
		return "", fmt.Errorf("create local self-contained history bundle: %w", err)
	}
	raw, err := os.ReadFile(tmpBundle)
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > b.cfg.MaxBundleBytes {
		return "", fmt.Errorf("local self-contained history bundle (%d bytes) exceeds max_bundle_bytes (%d)", len(raw), b.cfg.MaxBundleBytes)
	}
	if err := verifyBundleObjectFormat(raw, ws.objectFormat); err != nil {
		return "", err
	}
	if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
		return "", err
	}
	return bundleFile, nil
}

func (b *GitBundleStore) captureRemoteGitHistory(
	ctx context.Context,
	ws *workspaceRecord,
	rws *remoteWorkspaceRecord,
	snapID string,
) (*remoteGitHistoryMeta, error) {
	headOID, headRef, remoteRefs, err := b.queryRemoteGitRefs(ctx, ws, rws)
	if err != nil {
		return nil, err
	}

	// Host decides what is known (Constraint #5): verify whether EVERY remote ref tip
	// (HEAD + all refs/heads/* + all refs/tags/*) already exists in ws.privateGitDir.
	allTips := make([]string, 0, len(remoteRefs)+1)
	allTips = append(allTips, headOID)
	refMap := make(map[string]string, len(remoteRefs))
	hasBranches, hasTags := false, false
	for _, rf := range remoteRefs {
		allTips = append(allTips, rf.oid)
		refMap[rf.name] = rf.oid
		if strings.HasPrefix(rf.name, "refs/heads/") {
			hasBranches = true
		} else if strings.HasPrefix(rf.name, "refs/tags/") {
			hasTags = true
		}
	}

	present, perr := verifyObjectsExistInStore(ctx, ws.privateGitDir, allTips)
	allKnown := perr == nil && present[headOID] == "commit"
	if allKnown {
		for _, rf := range remoteRefs {
			gotType := present[rf.oid]
			if strings.HasPrefix(rf.name, "refs/heads/") && gotType != "commit" {
				allKnown = false
				break
			}
			if strings.HasPrefix(rf.name, "refs/tags/") && gotType != "commit" && gotType != "tag" {
				allKnown = false
				break
			}
		}
	}
	// Verify every tip OID is reachable from THIS workspace's own history refs
	// (refs/yoke/hydrate-base, refs/yoke/snap-head/*, refs/yoke/snap-refs/*),
	// never merely an unpinned loose object or an object belonging to another ref.
	if allKnown {
		allKnown = verifyHistoryTipsReachableFromWorkspaceRefs(ctx, ws.privateGitDir, ws.objectFormat, headOID, remoteRefs, present)
	}

	if allKnown {
		// Zero-byte fast path: every remote commit/tag tip is already verified in Zone 1!
		ws.exportMu.Lock()
		headImportRef := "refs/yoke/snap-head/" + snapID
		_, uerr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "--no-deref", headImportRef, headOID)
		var headTreeOID string
		if uerr == nil {
			for rn, oid := range refMap {
				pinRef := snapRefsPrefix + snapID + "/" + strings.TrimPrefix(rn, "refs/")
				if _, rerr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "--no-deref", pinRef, oid); rerr != nil {
					uerr = rerr
					break
				}
			}
		}
		if uerr == nil {
			if tout, terr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
				"rev-parse", "--verify", headImportRef+"^{tree}"); terr == nil {
				headTreeOID = strings.TrimSpace(string(tout))
			} else {
				uerr = terr
			}
		}
		ws.exportMu.Unlock()
		if uerr == nil && headTreeOID != "" {
			if bundleFile, berr := b.materializeSelfContainedHistoryBundle(ctx, ws, snapID, headOID, refMap); berr == nil {
				return &remoteGitHistoryMeta{
					HeadRef:     headRef,
					HeadOID:     headOID,
					HeadTreeOID: headTreeOID,
					BundleFile:  bundleFile,
					HasBranches: hasBranches,
					HasTags:     hasTags,
					Refs:        refMap,
				}, nil
			}
		}
	}

	// New commits or tags exist on the remote: request a thin `--not` bundle using ONLY
	// host-known verified commit tips, falling back cleanly to a full bundle on any thin error.
	runRemoteGit := func(args ...string) (string, error) {
		argv := append(append([]string(nil), hardenedRemoteGitFlags...), args...)
		resp, rerr := rws.exec.Exec(ctx, executor.ExecReq{
			Cwd:  rws.remoteWorkDir,
			Argv: argv,
			Env:  hardenedRemoteGitEnv,
		})
		if rerr != nil {
			return "", rerr
		}
		if resp.ExitCode != 0 {
			return "", fmt.Errorf("remote git %v exited %d: %s", args, resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
		}
		return strings.TrimSpace(resp.Stdout), nil
	}

	defer func() {
		_, _ = rws.exec.Exec(context.Background(), executor.ExecReq{
			Cwd:  rws.remoteWorkDir,
			Argv: []string{"rm", "-f", snapHistoryBundleFilename},
		})
	}()

	bundleRemotePath := snapHistoryBundleFilename
	if rws.remoteWorkDir != "" && rws.remoteWorkDir != "." {
		bundleRemotePath = path.Join(rws.remoteWorkDir, snapHistoryBundleFilename)
	}

	createAndImport := func(knownTips []string) (*remoteGitHistoryMeta, error) {
		args := []string{"bundle", "create", snapHistoryBundleFilename, "--branches", "--tags", "HEAD"}
		isThin := len(knownTips) > 0
		if isThin {
			args = append(args, "--not")
			args = append(args, knownTips...)
		}
		if _, cerr := runRemoteGit(args...); cerr != nil {
			return nil, cerr
		}
		readResp, rerr := rws.exec.Read(ctx, executor.ReadReq{
			Path:  bundleRemotePath,
			Limit: b.cfg.MaxBundleBytes + 1,
		})
		if rerr != nil || readResp.Truncated || int64(len(readResp.Data)) > b.cfg.MaxBundleBytes || len(readResp.Data) == 0 {
			return nil, fmt.Errorf("read remote git history bundle failed (len=%d trunc=%v max=%d err=%v)",
				len(readResp.Data), readResp.Truncated, b.cfg.MaxBundleBytes, rerr)
		}
		return b.importUntrustedHistoryBundleWithMode(ctx, ws, snapID, headRef, headOID, readResp.Data, isThin)
	}

	knownTips := collectKnownCommitTips(ctx, ws.privateGitDir, ws.objectFormat, maxKnownCommitTips)
	if len(knownTips) > 0 {
		if meta, thinErr := createAndImport(knownTips); thinErr == nil {
			return meta, nil
		}
		// Thin bundle creation or prerequisite verification failed -> automatically fall back
		// to a full bundle (Constraint #6: never a partial snapshot!).
	}

	return createAndImport(nil)
}

// SetUntrustedGitTimeout overrides the host-side git timeout for untrusted remote bundles.
func (b *GitBundleStore) SetUntrustedGitTimeout(d time.Duration) {
	b.mu.Lock()
	if d > 0 {
		b.untrustedGitTimeout = d
	}
	b.mu.Unlock()
}

// SetMaxHistorySnapshots overrides the per-workspace retained git history bundle count (default 2).
func (b *GitBundleStore) SetMaxHistorySnapshots(n int) {
	b.mu.Lock()
	if n > 0 {
		b.maxHistorySnapshots = n
	}
	b.mu.Unlock()
}

func (b *GitBundleStore) getUntrustedGitTimeout() time.Duration {
	b.mu.RLock()
	d := b.untrustedGitTimeout
	b.mu.RUnlock()
	if d > 0 {
		return d
	}
	return defaultUntrustedGitTimeout
}

func (b *GitBundleStore) getMaxHistorySnapshots() int {
	b.mu.RLock()
	n := b.maxHistorySnapshots
	b.mu.RUnlock()
	if n > 0 {
		return n
	}
	return defaultMaxHistorySnapshots
}

// importUntrustedHistoryBundle validates and imports an untrusted git history bundle from
// Zone 2 into Zone 1's private bare git store under strict fsckObjects enforcement, size cap,
// and bounded execution timeout (Bug C).
func (b *GitBundleStore) importUntrustedHistoryBundle(
	ctx context.Context,
	ws *workspaceRecord,
	snapID, headRef, headOID string,
	rawBundle []byte,
) (*remoteGitHistoryMeta, error) {
	return b.importUntrustedHistoryBundleWithMode(ctx, ws, snapID, headRef, headOID, rawBundle, false)
}

func (b *GitBundleStore) importUntrustedHistoryBundleWithMode(
	ctx context.Context,
	ws *workspaceRecord,
	snapID, headRef, headOID string,
	rawBundle []byte,
	isThin bool,
) (*remoteGitHistoryMeta, error) {
	if len(rawBundle) == 0 {
		return nil, fmt.Errorf("empty remote git history bundle")
	}
	if int64(len(rawBundle)) > b.cfg.MaxBundleBytes {
		return nil, fmt.Errorf("remote git history bundle (%d bytes) exceeds max_bundle_bytes (%d)",
			len(rawBundle), b.cfg.MaxBundleBytes)
	}
	if err := verifyBundleObjectFormat(rawBundle, ws.objectFormat); err != nil {
		return nil, fmt.Errorf("remote git history bundle object format check failed: %w", err)
	}
	if !isThin {
		if err := verifyBundleHasNoPrerequisites(rawBundle); err != nil {
			return nil, fmt.Errorf("remote git history bundle prerequisite check failed: %w", err)
		}
	}

	gitCtx, cancel := context.WithTimeout(ctx, b.getUntrustedGitTimeout())
	defer cancel()

	bundleFile := "yoke-snap-" + snapID + ".bundle"
	bundlePath := filepath.Join(ws.privateGitDir, bundleFile)
	if isThin {
		bundlePath = filepath.Join(ws.privateGitDir, ".yoke-thin-"+snapID+".bundle")
	}
	if err := os.WriteFile(bundlePath, rawBundle, 0o600); err != nil {
		return nil, err
	}
	if isThin {
		defer func() { _ = os.Remove(bundlePath) }()
	}

	fsckArgs := func(args ...string) []string {
		return append([]string{
			"-c", "transfer.fsckObjects=true",
			"-c", "fetch.fsckObjects=true",
			"-c", "receive.fsckObjects=true",
		}, args...)
	}

	// Inspect and validate advertised refs strictly in Zone 1; reject any refs outside HEAD/refs/heads/*/refs/tags/*.
	headsOut, err := runGit(gitCtx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
		fsckArgs("bundle", "list-heads", bundlePath)...)
	if err != nil {
		_ = os.Remove(bundlePath)
		return nil, fmt.Errorf("list heads of untrusted remote bundle: %w", err)
	}
	hasBranches, hasTags, hasHead := false, false, false
	advertisedRefs := make(map[string]string)
	var fetchRefSpecs []string
	var importedPinRefs []string
	headImportRef := "refs/yoke/snap-head/" + snapID
	for _, line := range strings.Split(strings.TrimSpace(string(headsOut)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		refOID := strings.ToLower(strings.TrimSpace(fields[0]))
		refName := fields[1]
		if !isValidHexOID(refOID, ws.objectFormat) {
			_ = os.Remove(bundlePath)
			return nil, fmt.Errorf("invalid OID %q for ref %q in remote git history bundle", refOID, refName)
		}
		switch {
		case refName == "HEAD":
			hasHead = true
			if headOID == "" {
				headOID = refOID
			}
			fetchRefSpecs = append(fetchRefSpecs, "HEAD:"+headImportRef)
			importedPinRefs = append(importedPinRefs, headImportRef)
		case strings.HasPrefix(refName, "refs/heads/"):
			hasBranches = true
			advertisedRefs[refName] = refOID
			pinRef := snapRefsPrefix + snapID + "/" + strings.TrimPrefix(refName, "refs/")
			fetchRefSpecs = append(fetchRefSpecs, refName+":"+pinRef)
			importedPinRefs = append(importedPinRefs, pinRef)
		case strings.HasPrefix(refName, "refs/tags/"):
			hasTags = true
			advertisedRefs[refName] = refOID
			pinRef := snapRefsPrefix + snapID + "/" + strings.TrimPrefix(refName, "refs/")
			fetchRefSpecs = append(fetchRefSpecs, refName+":"+pinRef)
			importedPinRefs = append(importedPinRefs, pinRef)
		default:
			_ = os.Remove(bundlePath)
			return nil, fmt.Errorf("unexpected ref %q in remote git history bundle", refName)
		}
	}
	if !hasHead {
		_ = os.Remove(bundlePath)
		return nil, fmt.Errorf("remote git history bundle missing HEAD")
	}

	// Import HEAD + branches + tags into Zone 1's private bare object store with
	// transfer.fsckObjects=true + fetch.fsckObjects=true and bounded timeout.
	// For thin bundles, git fetch verifies all prerequisites and connectivity against ws.privateGitDir!
	ws.exportMu.Lock()
	fetchArgs := append([]string{"fetch", "-q", "--no-tags", bundlePath}, fetchRefSpecs...)
	_, fetchErr := runGit(gitCtx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
		fsckArgs(fetchArgs...)...)
	var headTreeOID string
	if fetchErr == nil {
		if tout, terr := runGit(gitCtx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
			"rev-parse", "--verify", headImportRef+"^{tree}"); terr == nil {
			headTreeOID = strings.TrimSpace(string(tout))
		} else {
			fetchErr = terr
		}
	}
	if fetchErr != nil || headTreeOID == "" {
		for _, pr := range importedPinRefs {
			_, _ = runGit(context.Background(), "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "-d", pr)
		}
	}
	ws.exportMu.Unlock()
	if fetchErr != nil || headTreeOID == "" {
		_ = os.Remove(bundlePath)
		return nil, fmt.Errorf("import remote HEAD tree in Zone 1: %w", fetchErr)
	}

	// If this was a thin bundle, materialize a self-contained rehydrate bundle locally
	// from ws.privateGitDir so Rehydrate into a fresh empty sandbox always succeeds.
	if isThin {
		var merr error
		bundleFile, merr = b.materializeSelfContainedHistoryBundle(gitCtx, ws, snapID, headOID, advertisedRefs)
		if merr != nil {
			ws.exportMu.Lock()
			for _, pr := range importedPinRefs {
				_, _ = runGit(context.Background(), "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "-d", pr)
			}
			ws.exportMu.Unlock()
			return nil, fmt.Errorf("materialize self-contained bundle after thin import: %w", merr)
		}
	}

	return &remoteGitHistoryMeta{
		HeadRef:     headRef,
		HeadOID:     headOID,
		HeadTreeOID: headTreeOID,
		BundleFile:  bundleFile,
		HasBranches: hasBranches,
		HasTags:     hasTags,
		Refs:        advertisedRefs,
	}, nil
}

// pruneOldRemoteGitHistory enforces bounded host disk usage (Bug B) by retaining history
// bundles (yoke-snap-*.bundle) and refs/yoke/snap-head/* for ONLY the latest
// MaxHistorySnapshots (default 2) snapshots of ws, deleting older bundles/refs and
// running git gc --prune=now on the private store when anything is pruned.
func (b *GitBundleStore) pruneOldRemoteGitHistory(ctx context.Context, ws *workspaceRecord) {
	if ws == nil || strings.TrimSpace(ws.privateGitDir) == "" {
		return
	}
	retain := b.getMaxHistorySnapshots()

	type snapOrder struct {
		snapID     string
		createdAt  time.Time
		bundleFile string
	}

	b.inner.mu.RLock()
	createdBySnap := make(map[string]time.Time)
	wsSnaps := make(map[string]bool)
	for sid, rec := range b.inner.snapshots {
		if rec.meta.WorkspaceID == ws.id {
			wsSnaps[sid] = true
			createdBySnap[sid] = rec.meta.CreatedAt
		}
	}
	b.inner.mu.RUnlock()

	b.mu.Lock()
	var withHist []snapOrder
	for sid, hist := range b.snapHistory {
		if !wsSnaps[sid] || hist == nil {
			continue
		}
		withHist = append(withHist, snapOrder{
			snapID:     sid,
			createdAt:  createdBySnap[sid],
			bundleFile: hist.BundleFile,
		})
	}
	sort.Slice(withHist, func(i, j int) bool {
		if !withHist[i].createdAt.Equal(withHist[j].createdAt) {
			return withHist[i].createdAt.After(withHist[j].createdAt)
		}
		return withHist[i].snapID > withHist[j].snapID
	})

	keepSnaps := make(map[string]bool, retain)
	keepBundles := make(map[string]bool, retain)
	var toDrop []snapOrder
	for i, item := range withHist {
		if i < retain {
			keepSnaps[item.snapID] = true
			if item.bundleFile != "" {
				keepBundles[item.bundleFile] = true
			}
		} else {
			toDrop = append(toDrop, item)
			delete(b.snapHistory, item.snapID)
		}
	}
	b.mu.Unlock()

	prunedAny := false
	for _, item := range toDrop {
		if item.bundleFile != "" {
			if rerr := os.Remove(filepath.Join(ws.privateGitDir, item.bundleFile)); rerr == nil {
				prunedAny = true
			}
		}
	}

	// Sweep any orphaned yoke-snap-*.bundle files not in the retained set.
	if entries, rerr := os.ReadDir(ws.privateGitDir); rerr == nil {
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasPrefix(name, "yoke-snap-") || !strings.HasSuffix(name, ".bundle") {
				continue
			}
			if !keepBundles[name] {
				if os.Remove(filepath.Join(ws.privateGitDir, name)) == nil {
					prunedAny = true
				}
			}
		}
	}

	gcCtx, cancel := context.WithTimeout(ctx, b.getUntrustedGitTimeout())
	defer cancel()

	ws.exportMu.Lock()
	if refsOut, rerr := runGit(gcCtx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
		"for-each-ref", "--format=%(refname)", "refs/yoke/snap-head/", snapRefsPrefix); rerr == nil {
		for _, refName := range strings.Split(strings.TrimSpace(string(refsOut)), "\n") {
			refName = strings.TrimSpace(refName)
			if refName == "" {
				continue
			}
			var sid string
			if strings.HasPrefix(refName, "refs/yoke/snap-head/") {
				sid = strings.TrimPrefix(refName, "refs/yoke/snap-head/")
			} else if strings.HasPrefix(refName, snapRefsPrefix) {
				rest := strings.TrimPrefix(refName, snapRefsPrefix)
				if slash := strings.IndexByte(rest, '/'); slash > 0 {
					sid = rest[:slash]
				}
			}
			if sid != "" && !keepSnaps[sid] {
				if _, derr := runGit(gcCtx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
					"update-ref", "-d", refName); derr == nil {
					prunedAny = true
				}
			}
		}
	}
	if prunedAny {
		// Safe: refs/yoke/snapshots/* and the retained latest refs/yoke/snap-head/* remain pinned.
		_, _ = runGit(gcCtx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
			"-c", "gc.pruneExpire=now", "gc", "--prune=now", "--quiet")
	}
	ws.exportMu.Unlock()
}

func (b *GitBundleStore) rehydrateFromGitHistory(
	ctx context.Context,
	ws *workspaceRecord,
	snapRec *snapshotRecord,
	hist *remoteGitHistoryMeta,
	bundleBytes []byte,
	ex executor.WorkspaceExecutor,
	remoteWorkDir string,
) error {
	fmtName, err := validateObjectFormat(ws.objectFormat)
	if err != nil {
		return err
	}
	if err := verifyBundleObjectFormat(bundleBytes, fmtName); err != nil {
		return err
	}
	if err := checkRemoteGitSupportsFormat(ctx, ex, remoteWorkDir, fmtName); err != nil {
		return err
	}
	initFmtArgs, err := gitInitObjectFormatArgs(fmtName)
	if err != nil {
		return err
	}
	stepEnv := make(map[string]string, len(hardenedRemoteGitEnv)+1)
	maps.Copy(stepEnv, hardenedRemoteGitEnv)
	if fmtName == ObjectFormatSHA1 {
		stepEnv["GIT_DEFAULT_HASH"] = ObjectFormatSHA1
	}
	sum := sha256.Sum256(bundleBytes)
	bundleSHA := hex.EncodeToString(sum[:])

	bundleDest := hydrateBundleFilename
	if remoteWorkDir != "." {
		bundleDest = path.Join(remoteWorkDir, hydrateBundleFilename)
	}
	if _, err := ex.Upload(ctx, executor.UploadReq{
		DestPath: bundleDest,
		Data:     bundleBytes,
		Mode:     0o600,
		SHA256:   bundleSHA,
		IsBundle: true,
	}); err != nil {
		return fmt.Errorf("upload rehydrate git history bundle: %w", err)
	}
	defer func() {
		_, _ = ex.Exec(context.Background(), executor.ExecReq{
			Cwd:  remoteWorkDir,
			Argv: []string{"rm", "-f", hydrateBundleFilename},
		})
	}()

	runStep := func(label string, argv []string) error {
		resp, err := ex.Exec(ctx, executor.ExecReq{
			Cwd:  remoteWorkDir,
			Argv: argv,
			Env:  stepEnv,
		})
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if resp.ExitCode != 0 {
			return fmt.Errorf("%s exited %d: %s", label, resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
		}
		return nil
	}

	preCheck, cerr := ex.Exec(ctx, executor.ExecReq{
		Cwd:  remoteWorkDir,
		Argv: []string{"/bin/sh", "-c", "if [ -e .git ] || [ -L .git ]; then exit 42; fi"},
	})
	if cerr != nil {
		return fmt.Errorf("verify clean remote target directory: %w", cerr)
	}
	if preCheck.ExitCode == 42 {
		return fmt.Errorf("%w: remote target directory %q already contains .git", ErrUnsafeRestore, remoteWorkDir)
	}
	if preCheck.ExitCode != 0 {
		return fmt.Errorf("verify clean remote target directory exited %d", preCheck.ExitCode)
	}

	gitCmd := func(args ...string) []string {
		return append(append([]string(nil), hardenedRemoteGitFlags...), args...)
	}

	initArgs := append([]string{"init", "-q", "--template="}, initFmtArgs...)
	if err := runStep("remote git init", gitCmd(initArgs...)); err != nil {
		return err
	}
	if hist.HasBranches {
		if err := runStep("remote git fetch branches", gitCmd("fetch", "-q", hydrateBundleFilename, "refs/heads/*:refs/heads/*")); err != nil {
			return err
		}
	}
	if hist.HasTags {
		if err := runStep("remote git fetch tags", gitCmd("fetch", "-q", hydrateBundleFilename, "refs/tags/*:refs/tags/*")); err != nil {
			return err
		}
	}
	if err := runStep("remote git fetch HEAD", gitCmd("fetch", "-q", hydrateBundleFilename, "HEAD")); err != nil {
		return err
	}

	if strings.HasPrefix(hist.HeadRef, "refs/heads/") {
		branchName := strings.TrimPrefix(hist.HeadRef, "refs/heads/")
		if err := runStep("remote git checkout branch", gitCmd("checkout", "-q", "-f", branchName)); err != nil {
			return err
		}
	} else {
		if err := runStep("remote git checkout detached HEAD", gitCmd("checkout", "-q", "--detach", "FETCH_HEAD")); err != nil {
			return err
		}
	}

	if err := runStep("remove hydrate bundle", []string{"rm", "-f", hydrateBundleFilename}); err != nil {
		return err
	}

	// Apply ONLY the working-tree delta (untracked files, unstaged modifications, deletions)
	// between HEAD^{tree} and snapRec.meta.TreeOID WITHOUT committing them into HEAD.
	if hist.HeadTreeOID != snapRec.meta.TreeOID {
		if err := b.applyWorkingTreeOverlay(ctx, ws, hist.HeadTreeOID, snapRec.meta.TreeOID, ex, remoteWorkDir); err != nil {
			return fmt.Errorf("apply working-tree overlay on rehydrate: %w", err)
		}
	}
	return nil
}

func (b *GitBundleStore) applyWorkingTreeOverlay(
	ctx context.Context,
	ws *workspaceRecord,
	headTreeOID, targetTreeOID string,
	ex executor.WorkspaceExecutor,
	remoteWorkDir string,
) error {
	rawOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
		"diff-tree", "-r", "-z", "--raw", "--no-abbrev", headTreeOID, targetTreeOID)
	if err != nil {
		return fmt.Errorf("diff HEAD tree %s vs snapshot tree %s: %w", headTreeOID, targetTreeOID, err)
	}
	entries, err := parseDiffTreeRawZ(rawOut)
	if err != nil {
		return fmt.Errorf("parse working-tree overlay diff: %w", err)
	}

	for _, e := range entries {
		normRel, nerr := NormalizeRelPath(e.path1)
		if nerr != nil {
			return fmt.Errorf("%w: overlay path %q: %v", ErrUnsafeRestore, e.path1, nerr)
		}
		if e.oldMode == "160000" || e.newMode == "160000" {
			return fmt.Errorf("working-tree overlay does not support gitlink/nested repo entry %q", normRel)
		}
		writePath := normRel
		if remoteWorkDir != "" && remoteWorkDir != "." {
			writePath = path.Join(remoteWorkDir, normRel)
		}

		status := e.status
		if len(status) > 0 && status[0] == 'D' {
			resp, derr := ex.Exec(ctx, executor.ExecReq{
				Cwd:  remoteWorkDir,
				Argv: []string{"rm", "-f", "--", normRel},
			})
			if derr != nil || resp.ExitCode != 0 {
				return fmt.Errorf("remove deleted overlay path %q: exit=%d err=%v", normRel, resp.ExitCode, derr)
			}
			continue
		}

		blobBytes, berr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "cat-file", "blob", e.newOID)
		if berr != nil {
			return fmt.Errorf("read overlay blob %s (%s): %w", e.newOID, normRel, berr)
		}

		if e.newMode == "120000" {
			target := string(blobBytes)
			resp, lerr := ex.Exec(ctx, executor.ExecReq{
				Cwd:  remoteWorkDir,
				Argv: []string{"/bin/sh", "-c", `mkdir -p "$(dirname "$2")" && rm -rf "$2" && ln -s "$1" "$2"`, "_", target, normRel},
			})
			if lerr != nil || resp.ExitCode != 0 {
				return fmt.Errorf("restore symlink overlay %q: exit=%d err=%v stderr=%q", normRel, resp.ExitCode, lerr, resp.Stderr)
			}
			continue
		}

		var mode uint32 = 0o644
		if e.newMode == "100755" {
			mode = 0o755
		}
		// If replacing a symlink with a regular file (type change), remove symlink first so Write does not follow it.
		if e.oldMode == "120000" {
			_, _ = ex.Exec(ctx, executor.ExecReq{
				Cwd:  remoteWorkDir,
				Argv: []string{"rm", "-f", "--", normRel},
			})
		}
		if _, werr := ex.Write(ctx, executor.WriteReq{
			Path:       writePath,
			Data:       blobBytes,
			Mode:       mode,
			CreateDirs: true,
		}); werr != nil {
			return fmt.Errorf("write overlay file %q: %w", normRel, werr)
		}
	}
	return nil
}

func snapshotRefName(snapID string) string {
	return "refs/yoke/snapshots/" + strings.TrimSpace(snapID)
}

func (b *GitBundleStore) pinSnapshotCommit(ctx context.Context, ws *workspaceRecord, snapID, treeOID string, now time.Time) (string, error) {
	ws.exportMu.Lock()
	defer ws.exportMu.Unlock()

	commitOID, err := createCommitFromTree(ctx, ws.privateGitDir, treeOID, ws.privateBaseCommitOID, ExportGitReq{
		CommitMessage: "yoke snapshot " + snapID,
	}, now, false)
	if err != nil {
		return "", err
	}
	ref := snapshotRefName(snapID)
	if _, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "--no-deref", ref, commitOID); err != nil {
		return "", err
	}
	return commitOID, nil
}

func (b *GitBundleStore) createSnapshotBundle(ctx context.Context, ws *workspaceRecord, snapRec *snapshotRecord) ([]byte, string, error) {
	tmpDir, err := os.MkdirTemp("", "yoke-bundle-rehydrate-*")
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	bndPath := filepath.Join(tmpDir, "rehydrate.bundle")

	ws.exportMu.Lock()
	defer ws.exportMu.Unlock()

	ref := snapshotRefName(snapRec.meta.SnapshotID)
	if _, rerr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "rev-parse", "--verify", ref); rerr != nil {
		commitOID, cerr := createCommitFromTree(ctx, ws.privateGitDir, snapRec.meta.TreeOID, ws.privateBaseCommitOID, ExportGitReq{
			CommitMessage: "yoke snapshot " + snapRec.meta.SnapshotID,
		}, b.inner.now(), false)
		if cerr != nil {
			return nil, "", cerr
		}
		if _, uerr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "--no-deref", ref, commitOID); uerr != nil {
			return nil, "", uerr
		}
	}

	if _, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "bundle", "create", bndPath, ref); err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(bndPath)
	if err != nil {
		return nil, "", err
	}
	if verr := verifyBundleObjectFormat(raw, ws.objectFormat); verr != nil {
		return nil, "", verr
	}
	return raw, ref, nil
}

func (b *GitBundleStore) manifestPath(wsID string) string {
	parent := strings.TrimSpace(b.cfg.PrivateStoreDir)
	wsID = strings.TrimSpace(wsID)
	if parent == "" || wsID == "" || strings.ContainsAny(wsID, "/\\:\x00") || wsID == "." || wsID == ".." {
		return ""
	}
	return filepath.Join(parent, wsID+".manifest.json")
}

func (b *GitBundleStore) saveWorkspaceManifest(wsID, remoteWorkDir string) error {
	mp := b.manifestPath(wsID)
	if mp == "" {
		return nil
	}
	b.mu.RLock()
	histCopy := make(map[string]*remoteGitHistoryMeta, len(b.snapHistory))
	for k, v := range b.snapHistory {
		if v != nil {
			histCopy[k] = cloneGitHistoryMeta(v)
		}
	}
	b.mu.RUnlock()

	b.inner.mu.RLock()
	ws, ok := b.inner.workspaces[wsID]
	if !ok {
		b.inner.mu.RUnlock()
		return fmt.Errorf("%w: %q", ErrWorkspaceNotFound, wsID)
	}
	snaps := make(map[string]persistedSnapshotRecord)
	for sid, rec := range b.inner.snapshots {
		if rec.meta.WorkspaceID != wsID {
			continue
		}
		ps := toPersistedSnapshot(rec)
		if h, ok := histCopy[sid]; ok {
			ps.GitHistory = h
		}
		snaps[sid] = ps
	}
	manifest := persistedWorkspaceManifest{
		WorkspaceID:           ws.id,
		EnvID:                 ws.envID,
		RepoPath:              ws.repoPath,
		WorktreePath:          ws.worktreePath,
		CanonicalWorktreePath: ws.canonicalWorktreePath,
		RemoteWorkDir:         remoteWorkDir,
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
		CreatedAt:             ws.createdAt,
		Snapshots:             snaps,
	}
	b.inner.mu.RUnlock()

	if err := os.MkdirAll(filepath.Dir(mp), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := mp + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, mp)
}

func (b *GitBundleStore) ensureLoaded(wsID string) error {
	wsID = strings.TrimSpace(wsID)
	if wsID == "" {
		return fmt.Errorf("%w: empty workspace_id", ErrWorkspaceNotFound)
	}
	if _, err := b.inner.getWorkspace(wsID); err == nil {
		return nil
	}
	mp := b.manifestPath(wsID)
	if mp == "" {
		return fmt.Errorf("%w: %q", ErrWorkspaceNotFound, wsID)
	}
	raw, err := os.ReadFile(mp)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: %q", ErrWorkspaceNotFound, wsID)
		}
		return fmt.Errorf("read workspace manifest %q: %w", wsID, err)
	}
	var m persistedWorkspaceManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("decode workspace manifest %q: %w", wsID, err)
	}
	if m.WorkspaceID != wsID || strings.TrimSpace(m.PrivateGitDir) == "" {
		return fmt.Errorf("%w: corrupt workspace manifest for %q", ErrUnsafeRestore, wsID)
	}
	if info, serr := os.Stat(m.PrivateGitDir); serr != nil || !info.IsDir() {
		return fmt.Errorf("%w: private object store %q missing for workspace %q", ErrWorkspaceNotFound, m.PrivateGitDir, wsID)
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
		createdAt:             m.CreatedAt,
	}

	b.inner.mu.Lock()
	if _, exists := b.inner.workspaces[wsID]; !exists {
		b.inner.workspaces[wsID] = ws
		for sid, ps := range m.Snapshots {
			rec := fromPersistedSnapshot(ps)
			if rec.meta.ObjectFormat == "" {
				rec.meta.ObjectFormat = objFmt
			}
			b.inner.snapshots[sid] = rec
		}
	}
	b.inner.mu.Unlock()

	b.mu.Lock()
	if b.snapHistory == nil {
		b.snapHistory = make(map[string]*remoteGitHistoryMeta)
	}
	if b.manifestWorkDirs == nil {
		b.manifestWorkDirs = make(map[string]string)
	}
	if strings.TrimSpace(m.RemoteWorkDir) != "" {
		b.manifestWorkDirs[wsID] = strings.TrimSpace(m.RemoteWorkDir)
	}
	for sid, ps := range m.Snapshots {
		if ps.GitHistory != nil {
			b.snapHistory[sid] = cloneGitHistoryMeta(ps.GitHistory)
		}
	}
	b.mu.Unlock()
	b.loadWorkspaceBlobIndex(wsID, objFmt)
	return nil
}

func toPersistedSnapshot(rec *snapshotRecord) persistedSnapshotRecord {
	ps := persistedSnapshotRecord{
		Meta:                    rec.meta,
		Symlinks:                copyStringMap(rec.symlinks),
		Files:                   copyBoolMap(rec.files),
		AllTreePaths:            append([]string(nil), rec.allTreePaths...),
		ForbiddenGitPaths:       copyStringMap(rec.forbiddenGitPaths),
		ForbiddenBackslashPaths: copyStringMap(rec.forbiddenBackslashPaths),
		Pinned:                  rec.pinned,
	}
	if rec.gitInternals != nil {
		entries := make(map[string]persistedGitInternalEntry, len(rec.gitInternals.Entries))
		for k, e := range rec.gitInternals.Entries {
			entries[k] = persistedGitInternalEntry{
				LogicalPath:   e.LogicalPath,
				Kind:          e.Kind,
				Mode:          e.Mode,
				SHA256:        e.SHA256,
				SymlinkTarget: e.SymlinkTarget,
			}
		}
		ps.GitInternals = &persistedGitInternals{
			WorktreeGitDir: rec.gitInternals.WorktreeGitDir,
			CommonGitDir:   rec.gitInternals.CommonGitDir,
			Entries:        entries,
			Digest:         rec.gitInternals.Digest,
		}
	}
	return ps
}

func fromPersistedSnapshot(ps persistedSnapshotRecord) *snapshotRecord {
	rec := &snapshotRecord{
		meta:                    ps.Meta,
		symlinks:                copyStringMap(ps.Symlinks),
		files:                   copyBoolMap(ps.Files),
		allTreePaths:            append([]string(nil), ps.AllTreePaths...),
		forbiddenGitPaths:       copyStringMap(ps.ForbiddenGitPaths),
		forbiddenBackslashPaths: copyStringMap(ps.ForbiddenBackslashPaths),
		pinned:                  ps.Pinned,
	}
	if ps.GitInternals != nil {
		entries := make(map[string]gitInternalEntry, len(ps.GitInternals.Entries))
		for k, e := range ps.GitInternals.Entries {
			entries[k] = gitInternalEntry{
				LogicalPath:   e.LogicalPath,
				Kind:          e.Kind,
				Mode:          e.Mode,
				SHA256:        e.SHA256,
				SymlinkTarget: e.SymlinkTarget,
			}
		}
		rec.gitInternals = &gitInternalsInventory{
			WorktreeGitDir: ps.GitInternals.WorktreeGitDir,
			CommonGitDir:   ps.GitInternals.CommonGitDir,
			Entries:        entries,
			Digest:         ps.GitInternals.Digest,
		}
	}
	return rec
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
