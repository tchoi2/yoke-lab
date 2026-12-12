package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/executor"
)

const snapHistoryBundleFilename = ".tawl-snap.bundle"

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
	HeadRef     string `json:"head_ref,omitempty"`
	HeadOID     string `json:"head_oid,omitempty"`
	HeadTreeOID string `json:"head_tree_oid,omitempty"`
	BundleFile  string `json:"bundle_file,omitempty"`
	HasBranches bool   `json:"has_branches,omitempty"`
	HasTags     bool   `json:"has_tags,omitempty"`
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
}

type persistedWorkspaceManifest struct {
	WorkspaceID           string                             `json:"workspace_id"`
	EnvID                 string                             `json:"env_id,omitempty"`
	RepoPath              string                             `json:"repo_path"`
	WorktreePath          string                             `json:"worktree_path"`
	CanonicalWorktreePath string                             `json:"canonical_worktree_path"`
	RemoteWorkDir         string                             `json:"remote_work_dir"`
	GitDir                string                             `json:"git_dir"`
	GitCommonDir          string                             `json:"git_common_dir"`
	PrivateGitDir         string                             `json:"private_git_dir"`
	PrivateBaseCommitOID  string                             `json:"private_base_commit_oid"`
	ManagedWorktree       bool                               `json:"managed_worktree"`
	BoundPolicy           PathPolicy                         `json:"bound_policy"`
	BoundSpecHash         string                             `json:"bound_spec_hash,omitempty"`
	BoundSessionKey       string                             `json:"bound_session_key,omitempty"`
	IgnoreInternalDirs    []string                           `json:"ignore_internal_dirs,omitempty"`
	BaseSnapshotID        string                             `json:"base_snapshot_id"`
	LatestSnapshotID      string                             `json:"latest_snapshot_id"`
	CreatedAt             time.Time                          `json:"created_at"`
	Snapshots             map[string]persistedSnapshotRecord `json:"snapshots"`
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
// Zone 1 private bare git store: the pinned ref refs/tawl/snapshots/<snapshotID> MUST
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
	if info, serr := os.Stat(ws.privateGitDir); serr != nil || !info.IsDir() {
		return fmt.Errorf("%w: private git store %q missing", ErrSnapshotNotFound, ws.privateGitDir)
	}

	ref := snapshotRefName(snapID)
	commitOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return fmt.Errorf("%w: pinned snapshot ref %q missing or invalid: %v", ErrSnapshotNotFound, ref, err)
	}
	commitOID := strings.TrimSpace(string(commitOut))
	treeOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "rev-parse", "--verify", commitOID+"^{tree}")
	if err != nil {
		return fmt.Errorf("%w: pinned snapshot commit %q tree unreadable: %v", ErrSnapshotNotFound, commitOID, err)
	}
	resolvedTree := strings.TrimSpace(string(treeOut))
	if resolvedTree != rec.meta.TreeOID {
		return fmt.Errorf("%w: pinned snapshot ref %q tree %s != recorded %s", ErrSnapshotNotFound, ref, resolvedTree, rec.meta.TreeOID)
	}
	if _, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "cat-file", "-e", resolvedTree+"^{tree}"); err != nil {
		return fmt.Errorf("%w: snapshot tree object %s missing: %v", ErrSnapshotNotFound, resolvedTree, err)
	}

	// Fix #10 (round 2): verify full connectivity across ALL reachable commits, subtrees, and blobs!
	objListOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
		"rev-list", "--objects", "--no-object-names", commitOID)
	if err != nil {
		return fmt.Errorf("%w: enumerate reachable snapshot objects for %q: %v", ErrSnapshotNotFound, ref, err)
	}
	if strings.TrimSpace(string(objListOut)) == "" {
		return fmt.Errorf("%w: snapshot %q resolved to zero reachable git objects", ErrSnapshotNotFound, snapID)
	}
	checkOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, objListOut,
		"cat-file", "--batch-check=%(objectname) %(objecttype)")
	if err != nil {
		return fmt.Errorf("%w: verify snapshot object connectivity for %q: %v", ErrSnapshotNotFound, ref, err)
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

// Rehydrate hydrates a fresh remote sandbox from a verified Zone 1 snapshot captured
// on an earlier turn, preserving git commits/branches and uncommitted/untracked working-tree
// state when git history was captured, verifies the hydrated remote tree matches the
// Zone 1 snapshot tree OID byte-for-byte, and rebinds the active remote executor.
func (b *GitBundleStore) Rehydrate(ctx context.Context, req RehydrateReq) (MountHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return MountHandle{}, err
	}

	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		return MountHandle{}, fmt.Errorf("%w: workspace_id is required", ErrInvalidRequest)
	}
	snapID := strings.TrimSpace(req.SnapshotID)
	if snapID == "" {
		return MountHandle{}, fmt.Errorf("%w: snapshot_id is required for rehydrate", ErrInvalidRequest)
	}

	if err := b.VerifySnapshot(ctx, wsID, snapID); err != nil {
		return MountHandle{}, err
	}
	ws, err := b.inner.getWorkspace(wsID)
	if err != nil {
		return MountHandle{}, err
	}
	snapRec, err := b.inner.getSnapshot(wsID, snapID)
	if err != nil {
		return MountHandle{}, err
	}
	baseSnap, err := b.inner.getSnapshot(wsID, ws.baseSnapshotID)
	if err != nil {
		return MountHandle{}, err
	}

	if !req.Policy.IsZero() && !req.Policy.Equal(ws.boundPolicy) {
		return MountHandle{}, fmt.Errorf("%w: rehydrate policy mismatch for workspace %q", ErrPolicyMismatch, wsID)
	}
	if sh := strings.TrimSpace(req.SpecHash); sh != "" && ws.boundSpecHash != "" && sh != ws.boundSpecHash {
		return MountHandle{}, fmt.Errorf("%w: rehydrate spec_hash %q does not match bound %q", ErrPolicyMismatch, sh, ws.boundSpecHash)
	}
	if !req.Fence.IsZero() {
		if err := b.inner.validateFence(ctx, ws, req.Fence, true); err != nil {
			return MountHandle{}, err
		}
	}

	execClient := req.Executor
	if execClient == nil {
		execClient, err = b.resolveExecutor(ctx, wsID, strings.TrimSpace(req.EnvID))
		if err != nil {
			return MountHandle{}, err
		}
	}
	if err := checkGitWorkspaceSupported(execClient); err != nil {
		return MountHandle{}, err
	}

	remoteWorkDir := strings.TrimSpace(req.RemoteWorkDir)
	if remoteWorkDir == "" {
		b.mu.RLock()
		if existing, ok := b.remotes[wsID]; ok && existing.remoteWorkDir != "" {
			remoteWorkDir = existing.remoteWorkDir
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
			return MountHandle{}, fmt.Errorf("%w: invalid remote work_dir %q: %v", ErrUnsafeRestore, remoteWorkDir, nerr)
		}
		remoteWorkDir = normRemote
	}

	b.mu.RLock()
	hist := b.snapHistory[snapID]
	b.mu.RUnlock()

	usedHistory := false
	var rehydrateWarnings []string
	if hist != nil && strings.TrimSpace(hist.BundleFile) != "" && strings.TrimSpace(hist.HeadTreeOID) != "" {
		bundlePath := filepath.Join(ws.privateGitDir, hist.BundleFile)
		if rawBundle, rerr := os.ReadFile(bundlePath); rerr == nil && len(rawBundle) > 0 && int64(len(rawBundle)) <= b.cfg.MaxBundleBytes {
			if herr := b.rehydrateFromGitHistory(ctx, ws, snapRec, hist, rawBundle, execClient, remoteWorkDir); herr != nil {
				// Bug A: never wedge wake permanently on a failing history rehydrate (e.g. gitlink/nested repo);
				// clean remoteWorkDir and fall back cleanly to verified tree-only rehydrate with a recorded warning.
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
	}

	if !usedHistory {
		bundleBytes, bundleFetchRef, berr := b.createSnapshotBundle(ctx, ws, snapRec)
		if berr != nil {
			return MountHandle{}, fmt.Errorf("create rehydrate git bundle for snapshot %s: %w", snapID, berr)
		}
		if int64(len(bundleBytes)) > b.cfg.MaxBundleBytes {
			return MountHandle{}, fmt.Errorf("rehydrate git bundle (%d bytes) exceeds max_bundle_bytes %d",
				len(bundleBytes), b.cfg.MaxBundleBytes)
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
		if err := extractHydrateBundleRemote(ctx, execClient, remoteWorkDir, bundleFetchRef); err != nil {
			_, _ = execClient.Exec(context.Background(), executor.ExecReq{
				Cwd:  remoteWorkDir,
				Argv: []string{"rm", "-f", hydrateBundleFilename},
			})
			return MountHandle{}, fmt.Errorf("extract rehydrate git bundle in remote sandbox: %w", err)
		}
	}

	remoteCaptured, remoteInternals, err := b.downloadAndHashRemote(ctx, ws, execClient, remoteWorkDir)
	if err != nil {
		return MountHandle{}, fmt.Errorf("verify rehydrated remote snapshot: %w", err)
	}
	if dotGitEnt, ok := remoteInternals.Entries["remote:.git"]; !ok || dotGitEnt.Kind != "dir" {
		return MountHandle{}, fmt.Errorf("%w: rehydrated remote workspace missing .git directory entry", ErrUnsafeRestore)
	}
	if headEnt, ok := remoteInternals.Entries["remote:.git/HEAD"]; !ok || headEnt.Kind != "file" {
		return MountHandle{}, fmt.Errorf("%w: rehydrated remote workspace missing .git/HEAD file entry", ErrUnsafeRestore)
	}
	if cfgEnt, ok := remoteInternals.Entries["remote:.git/config"]; !ok || cfgEnt.Kind != "file" {
		return MountHandle{}, fmt.Errorf("%w: rehydrated remote workspace missing .git/config file entry", ErrUnsafeRestore)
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
	priorGitViols, gerr := diffGitInternals(baseSnap.gitInternals, snapRec.gitInternals, ws.exportedGitEntries)
	if gerr == nil && len(priorGitViols) == 0 {
		b.inner.mu.Lock()
		baseSnap.gitInternals = remoteInternals
		baseSnap.meta.GitInternalsHash = remoteInternals.Digest
		snapRec.gitInternals = remoteInternals
		snapRec.meta.GitInternalsHash = remoteInternals.Digest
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
		EnvID:          strings.TrimSpace(req.EnvID),
		WorktreePath:   remoteWorkDir,
		RepoPath:       ws.repoPath,
		GitDir:         ws.gitDir,
		GitCommonDir:   ws.gitCommonDir,
		PrivateGitDir:  ws.privateGitDir,
		BaseSnapshotID: ws.baseSnapshotID,
		BaseCommitOID:  baseSnap.meta.CommitOID,
		BaseTreeOID:    baseSnap.meta.TreeOID,
		BoundPolicy:    ws.boundPolicy,
		BoundSpecHash:  ws.boundSpecHash,
		CreatedAt:      ws.createdAt,
		Warnings:       rehydrateWarnings,
	}, nil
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
}

func (b *GitBundleStore) captureRemoteGitHistory(
	ctx context.Context,
	ws *workspaceRecord,
	rws *remoteWorkspaceRecord,
	snapID string,
) (*remoteGitHistoryMeta, error) {
	runRemoteGit := func(args ...string) (string, error) {
		argv := append(append([]string(nil), hardenedRemoteGitFlags...), args...)
		resp, err := rws.exec.Exec(ctx, executor.ExecReq{
			Cwd:  rws.remoteWorkDir,
			Argv: argv,
			Env:  hardenedRemoteGitEnv,
		})
		if err != nil {
			return "", err
		}
		if resp.ExitCode != 0 {
			return "", fmt.Errorf("remote git %v exited %d: %s", args, resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
		}
		return strings.TrimSpace(resp.Stdout), nil
	}

	headOID, err := runRemoteGit("rev-parse", "--verify", "HEAD^{commit}")
	if err != nil || headOID == "" {
		return nil, err
	}
	headRef := ""
	if sym, serr := runRemoteGit("symbolic-ref", "-q", "HEAD"); serr == nil && strings.HasPrefix(sym, "refs/heads/") {
		if _, cerr := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "check-ref-format", sym); cerr == nil {
			headRef = sym
		}
	}

	defer func() {
		_, _ = rws.exec.Exec(context.Background(), executor.ExecReq{
			Cwd:  rws.remoteWorkDir,
			Argv: []string{"rm", "-f", snapHistoryBundleFilename},
		})
	}()

	if _, err := runRemoteGit("bundle", "create", snapHistoryBundleFilename, "--branches", "--tags", "HEAD"); err != nil {
		return nil, err
	}

	bundleRemotePath := snapHistoryBundleFilename
	if rws.remoteWorkDir != "" && rws.remoteWorkDir != "." {
		bundleRemotePath = path.Join(rws.remoteWorkDir, snapHistoryBundleFilename)
	}
	readResp, err := rws.exec.Read(ctx, executor.ReadReq{
		Path:  bundleRemotePath,
		Limit: b.cfg.MaxBundleBytes + 1,
	})
	if err != nil || readResp.Truncated || int64(len(readResp.Data)) > b.cfg.MaxBundleBytes || len(readResp.Data) == 0 {
		return nil, fmt.Errorf("read remote git history bundle failed (len=%d trunc=%v max=%d err=%v)",
			len(readResp.Data), readResp.Truncated, b.cfg.MaxBundleBytes, err)
	}

	return b.importUntrustedHistoryBundle(ctx, ws, snapID, headRef, headOID, readResp.Data)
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
	if len(rawBundle) == 0 {
		return nil, fmt.Errorf("empty remote git history bundle")
	}
	if int64(len(rawBundle)) > b.cfg.MaxBundleBytes {
		return nil, fmt.Errorf("remote git history bundle (%d bytes) exceeds max_bundle_bytes (%d)",
			len(rawBundle), b.cfg.MaxBundleBytes)
	}

	gitCtx, cancel := context.WithTimeout(ctx, b.getUntrustedGitTimeout())
	defer cancel()

	bundleFile := "tawl-snap-" + snapID + ".bundle"
	bundlePath := filepath.Join(ws.privateGitDir, bundleFile)
	if err := os.WriteFile(bundlePath, rawBundle, 0o600); err != nil {
		return nil, err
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
	for _, line := range strings.Split(strings.TrimSpace(string(headsOut)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		refName := fields[1]
		switch {
		case refName == "HEAD":
			hasHead = true
		case strings.HasPrefix(refName, "refs/heads/"):
			hasBranches = true
		case strings.HasPrefix(refName, "refs/tags/"):
			hasTags = true
		default:
			_ = os.Remove(bundlePath)
			return nil, fmt.Errorf("unexpected ref %q in remote git history bundle", refName)
		}
	}
	if !hasHead {
		_ = os.Remove(bundlePath)
		return nil, fmt.Errorf("remote git history bundle missing HEAD")
	}

	// Import HEAD commit into Zone 1's private bare object store under refs/tawl/snap-head/<snapID>
	// with transfer.fsckObjects=true + fetch.fsckObjects=true and bounded timeout.
	ws.exportMu.Lock()
	headImportRef := "refs/tawl/snap-head/" + snapID
	_, fetchErr := runGit(gitCtx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
		fsckArgs("fetch", "-q", bundlePath, "HEAD:"+headImportRef)...)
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
		_, _ = runGit(context.Background(), "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "-d", headImportRef)
	}
	ws.exportMu.Unlock()
	if fetchErr != nil || headTreeOID == "" {
		_ = os.Remove(bundlePath)
		return nil, fmt.Errorf("import remote HEAD tree in Zone 1: %w", fetchErr)
	}

	return &remoteGitHistoryMeta{
		HeadRef:     headRef,
		HeadOID:     headOID,
		HeadTreeOID: headTreeOID,
		BundleFile:  bundleFile,
		HasBranches: hasBranches,
		HasTags:     hasTags,
	}, nil
}

// pruneOldRemoteGitHistory enforces bounded host disk usage (Bug B) by retaining history
// bundles (tawl-snap-*.bundle) and refs/tawl/snap-head/* for ONLY the latest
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

	// Sweep any orphaned tawl-snap-*.bundle files not in the retained set.
	if entries, rerr := os.ReadDir(ws.privateGitDir); rerr == nil {
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasPrefix(name, "tawl-snap-") || !strings.HasSuffix(name, ".bundle") {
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
		"for-each-ref", "--format=%(refname)", "refs/tawl/snap-head/"); rerr == nil {
		for _, refName := range strings.Split(strings.TrimSpace(string(refsOut)), "\n") {
			refName = strings.TrimSpace(refName)
			if refName == "" {
				continue
			}
			sid := strings.TrimPrefix(refName, "refs/tawl/snap-head/")
			if !keepSnaps[sid] {
				if _, derr := runGit(gcCtx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
					"update-ref", "-d", refName); derr == nil {
					prunedAny = true
				}
			}
		}
	}
	if prunedAny {
		// Safe: refs/tawl/snapshots/* and the retained latest refs/tawl/snap-head/* remain pinned.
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
			Env:  hardenedRemoteGitEnv,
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

	if err := runStep("remote git init", gitCmd("init", "-q", "--template=")); err != nil {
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
	return "refs/tawl/snapshots/" + strings.TrimSpace(snapID)
}

func (b *GitBundleStore) pinSnapshotCommit(ctx context.Context, ws *workspaceRecord, snapID, treeOID string, now time.Time) (string, error) {
	ws.exportMu.Lock()
	defer ws.exportMu.Unlock()

	commitOID, err := createCommitFromTree(ctx, ws.privateGitDir, treeOID, ws.privateBaseCommitOID, ExportGitReq{
		CommitMessage: "tawl snapshot " + snapID,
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
	tmpDir, err := os.MkdirTemp("", "tawl-bundle-rehydrate-*")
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
			CommitMessage: "tawl snapshot " + snapRec.meta.SnapshotID,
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
			cp := *v
			histCopy[k] = &cp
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
			b.inner.snapshots[sid] = fromPersistedSnapshot(ps)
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
			cp := *ps.GitHistory
			b.snapHistory[sid] = &cp
		}
	}
	b.mu.Unlock()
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
