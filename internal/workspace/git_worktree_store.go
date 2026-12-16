package workspace

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/hex"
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
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
)

// diffMutations holds internal unexported fault-injection knobs used exclusively
// by in-package mutation-control tests to verify every diff-gate check is live.
type diffMutations struct {
	DisableSymlinkCheck      bool
	DisableRenameCheck       bool
	DisableGitInternalsCheck bool
	DisableModeCheck         bool
	DisableFailClosed        bool
	DisableNoReplaceObjects  bool
}

// GitWorktreeStoreConfig configures a local C3 GitWorktreeStore.
type GitWorktreeStoreConfig struct {
	// RootDir is the base directory where managed git worktrees are created when
	// MaterializeReq.WorktreePath is empty and AttachExisting is false.
	RootDir string
	// PrivateStoreDir is the Zone 1-private parent directory (mode 0700) used to store
	// bare per-workspace git object directories outside every workspace/jail mount.
	// When empty, an OS temp directory (0700) is allocated per workspace and removed on Cleanup/Close.
	PrivateStoreDir string
	// FenceValidator validates LeaseFence tokens fail-closed on Snapshot and ExportGit (D4.4).
	// Zero-config stores with nil FenceValidator fail closed with ErrStaleFence unless
	// AllowUnfencedForTesting is explicitly set.
	FenceValidator FenceValidator
	// AllowUnfencedForTesting opts out of the mandatory FenceValidator requirement in tests only.
	AllowUnfencedForTesting bool `json:"-"`
	// EventSink optionally receives trusted Zone 1 C6 workspace.promote_rejected events.
	EventSink adapter.EventSink
	// DefaultIgnoreInternalDirs lists harness-only runtime dirs skipped during snapshots
	// when MaterializeReq.IgnoreInternalDirs is not explicitly supplied.
	DefaultIgnoreInternalDirs []string
	// Now overrides the clock for deterministic timestamps in tests.
	Now func() time.Time
}

type workspaceRecord struct {
	id                      string
	envID                   string
	repoPath                string
	worktreePath            string
	canonicalWorktreePath   string
	gitDir                  string
	gitCommonDir            string
	privateGitDir           string
	privateBaseCommitOID    string
	objectFormat            string
	managedWorktree         bool
	isShadowGitDir          bool
	allowAbsentRemoteGitDir bool
	boundPolicy             PathPolicy
	boundSpecHash           string
	boundSessionKey         string
	allowEmptyPolicy        bool
	ignoreInternalDirs      []string
	baseSnapshotID          string
	latestSnapshotID        string
	highestFenceToken       int64
	exportedGitEntries      map[string]gitInternalEntry
	exportMu                sync.Mutex
	createdAt               time.Time
}

type snapshotRecord struct {
	meta                    Snapshot
	gitInternals            *gitInternalsInventory
	symlinks                map[string]string
	files                   map[string]bool
	allTreePaths            []string
	forbiddenGitPaths       map[string]string
	forbiddenBackslashPaths map[string]string
	// pinned marks a snapshot used as an export/promote candidate; retention never prunes it.
	pinned bool
}

// GitWorktreeStore is the local Contract C3 WorkspaceStore backend using git
// plumbing, a Zone 1-private object store per workspace, and isolated git worktrees (D4.3, D4.5).
type GitWorktreeStore struct {
	cfg           GitWorktreeStoreConfig
	allowUnfenced bool
	mut           diffMutations

	mu         sync.RWMutex
	workspaces map[string]*workspaceRecord
	snapshots  map[string]*snapshotRecord
}

var _ WorkspaceStore = (*GitWorktreeStore)(nil)

// repoWorktreeMu serializes git worktree add/remove/prune operations per source
// repository path. Upstream git enumerates all entries under .git/worktrees/*
// during worktree add; concurrent add/remove on the same repo can race with a
// newly created worktree directory before its commondir file is written.
var (
	repoWorktreeMu    sync.Mutex
	repoWorktreeLocks = make(map[string]*sync.Mutex)
)

func runLockKeyGit(key string, args ...string) ([]byte, error) {
	fullArgs := append([]string{"-C", key}, args...)
	cmd := exec.Command("git", fullArgs...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"LANG=C",
		"LC_ALL=C",
		"LANGUAGE=C",
	}
	return cmd.Output()
}

func canonicalRepoLockKey(repoPath string) string {
	key := strings.TrimSpace(repoPath)
	if key == "" {
		return ""
	}
	if abs, err := filepath.Abs(key); err == nil {
		key = filepath.Clean(abs)
	}
	// Resolve canonical --git-common-dir so a repo root, subdirectory, or linked
	// worktree of the same repository always maps to the exact same mutex.
	if out, err := runLockKeyGit(key, "rev-parse", "--path-format=absolute", "--git-common-dir"); err == nil {
		if common := strings.TrimSpace(string(out)); common != "" {
			if resolved, rerr := filepath.EvalSymlinks(common); rerr == nil {
				return filepath.Clean(resolved)
			}
			return filepath.Clean(common)
		}
	} else if out, err := runLockKeyGit(key, "rev-parse", "--git-common-dir"); err == nil {
		if common := strings.TrimSpace(string(out)); common != "" {
			if !filepath.IsAbs(common) {
				common = filepath.Join(key, common)
			}
			if absCommon, aerr := filepath.Abs(common); aerr == nil {
				common = absCommon
			}
			if resolved, rerr := filepath.EvalSymlinks(common); rerr == nil {
				return filepath.Clean(resolved)
			}
			return filepath.Clean(common)
		}
	} else if out, err := runLockKeyGit(key, "rev-parse", "--show-toplevel"); err == nil {
		if top := strings.TrimSpace(string(out)); top != "" {
			if resolved, rerr := filepath.EvalSymlinks(top); rerr == nil {
				return filepath.Clean(resolved)
			}
			return filepath.Clean(top)
		}
	}
	if resolved, err := filepath.EvalSymlinks(key); err == nil {
		return filepath.Clean(resolved)
	}
	return key
}

func repoWorktreeLock(repoPath string) *sync.Mutex {
	key := canonicalRepoLockKey(repoPath)
	repoWorktreeMu.Lock()
	defer repoWorktreeMu.Unlock()
	m, ok := repoWorktreeLocks[key]
	if !ok {
		m = &sync.Mutex{}
		repoWorktreeLocks[key] = m
	}
	return m
}

// WithRepoWorktreeLock serializes git worktree add/remove/prune operations on
// the same source repository path across workspace stores and session managers
// so concurrent git invocations never race on .git/worktrees/*/commondir scans.
func WithRepoWorktreeLock(repoPath string, fn func() error) error {
	if fn == nil {
		return nil
	}
	mu := repoWorktreeLock(repoPath)
	mu.Lock()
	defer mu.Unlock()
	return fn()
}

// NewGitWorktreeStore constructs a GitWorktreeStore.
func NewGitWorktreeStore(cfg GitWorktreeStoreConfig) *GitWorktreeStore {
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &GitWorktreeStore{
		cfg:           cfg,
		allowUnfenced: cfg.AllowUnfencedForTesting,
		workspaces:    make(map[string]*workspaceRecord),
		snapshots:     make(map[string]*snapshotRecord),
	}
}

func (s *GitWorktreeStore) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *GitWorktreeStore) runGit(ctx context.Context, dir string, extraEnv []string, stdin []byte, args ...string) ([]byte, error) {
	return runGitWithOpts(ctx, dir, extraEnv, stdin, s.mut.DisableNoReplaceObjects, args...)
}

// Materialize creates a new linked git worktree (or attaches an existing git repo/worktree
// when AttachExisting is true), enforces restore hardening (path traversal, device nodes,
// and symlink checks), binds the compiled PathPolicy (+ optional SpecHash), provisions a
// Zone 1-private bare git object store outside the workspace, and records the immutable
// base snapshot including `.git/` internals.
func (s *GitWorktreeStore) Materialize(ctx context.Context, req MaterializeReq) (MountHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return MountHandle{}, err
	}

	// Bind compiled PathPolicy fail-closed at Materialize (only tests may opt out).
	boundPol := req.Policy.Canonical()
	if boundPol.IsEmpty() && !req.AllowEmptyPolicyForTesting {
		return MountHandle{}, fmt.Errorf("%w: non-empty Policy is required at Materialize", ErrPolicyUnbound)
	}
	boundSpecHash := strings.TrimSpace(req.SpecHash)

	// Validate all RepoBindings for path traversal before doing any filesystem work.
	for _, b := range req.Bindings {
		if mp := strings.TrimSpace(b.MountPath); mp != "" {
			if strings.ContainsRune(mp, 0) {
				return MountHandle{}, fmt.Errorf("%w: mount_path contains NUL byte", ErrUnsafeRestore)
			}
			if !filepath.IsAbs(mp) {
				if _, err := NormalizeRelPath(mp); err != nil {
					return MountHandle{}, fmt.Errorf("%w: invalid mount_path %q: %v", ErrUnsafeRestore, mp, err)
				}
			}
		}
	}

	repoPath := strings.TrimSpace(req.RepoPath)
	worktreePath := strings.TrimSpace(req.WorktreePath)
	ref := strings.TrimSpace(req.Ref)
	if len(req.Bindings) > 0 {
		if repoPath == "" {
			repoPath = strings.TrimSpace(req.Bindings[0].RepoURL)
		}
		if worktreePath == "" {
			worktreePath = strings.TrimSpace(req.Bindings[0].MountPath)
		}
		if ref == "" {
			ref = strings.TrimSpace(req.Bindings[0].Ref)
		}
	}

	if req.AttachExisting {
		if worktreePath == "" {
			worktreePath = repoPath
		}
		if repoPath == "" {
			repoPath = worktreePath
		}
	}
	if repoPath == "" {
		return MountHandle{}, fmt.Errorf("%w: repo_path is required", ErrInvalidRequest)
	}
	if strings.ContainsRune(repoPath, 0) || strings.ContainsRune(worktreePath, 0) {
		return MountHandle{}, fmt.Errorf("%w: path contains NUL byte", ErrUnsafeRestore)
	}

	absRepo, err := filepath.Abs(repoPath)
	if err != nil {
		return MountHandle{}, fmt.Errorf("resolve repo_path: %w", err)
	}
	absRepo = filepath.Clean(absRepo)

	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		wsID = "ws_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}

	if !req.Fence.IsZero() {
		if err := s.validateFence(ctx, nil, req.Fence, true); err != nil {
			return MountHandle{}, err
		}
	}

	var managed bool
	var absWorktree string
	var privateGitDir string
	cleanupOnErr := func() {
		if privateGitDir != "" {
			_ = os.RemoveAll(privateGitDir)
		}
		if managed && absWorktree != "" {
			wtMu := repoWorktreeLock(absRepo)
			wtMu.Lock()
			_, _ = runGit(context.Background(), absRepo, nil, nil, "worktree", "remove", "--force", absWorktree)
			wtMu.Unlock()
			_ = os.RemoveAll(absWorktree)
		}
	}

	var objectFormat string
	if req.AttachExisting {
		if worktreePath == "" {
			return MountHandle{}, fmt.Errorf("%w: worktree_path is required for attach_existing", ErrInvalidRequest)
		}
		absWorktree, err = filepath.Abs(worktreePath)
		if err != nil {
			return MountHandle{}, fmt.Errorf("resolve worktree_path: %w", err)
		}
		absWorktree = filepath.Clean(absWorktree)
		objectFormat, err = detectRepoObjectFormat(ctx, absWorktree, s.mut.DisableNoReplaceObjects)
		if err != nil {
			return MountHandle{}, err
		}
	} else {
		if ref == "" {
			ref = "HEAD"
		}
		objectFormat, err = detectRepoObjectFormat(ctx, absRepo, s.mut.DisableNoReplaceObjects)
		if err != nil {
			return MountHandle{}, err
		}
		// Pre-checkout restore hardening: validate git tree at ref before materializing files!
		treeEntries, verr := validateGitTreeBeforeCheckout(ctx, absRepo, ref, s.mut.DisableNoReplaceObjects)
		if verr != nil {
			return MountHandle{}, verr
		}

		if worktreePath == "" {
			rootDir := strings.TrimSpace(s.cfg.RootDir)
			if rootDir == "" {
				tmpRoot, merr := os.MkdirTemp("", "yoke-ws-*")
				if merr != nil {
					return MountHandle{}, fmt.Errorf("create workspace root: %w", merr)
				}
				absWorktree = filepath.Join(tmpRoot, wsID)
			} else {
				absRoot, aerr := filepath.Abs(rootDir)
				if aerr != nil {
					return MountHandle{}, fmt.Errorf("resolve store root_dir: %w", aerr)
				}
				if err := os.MkdirAll(absRoot, 0o700); err != nil {
					return MountHandle{}, fmt.Errorf("create store root_dir: %w", err)
				}
				absWorktree = filepath.Join(absRoot, wsID)
			}
			managed = true
		} else {
			if !filepath.IsAbs(worktreePath) {
				if _, nerr := NormalizeRelPath(worktreePath); nerr != nil {
					return MountHandle{}, fmt.Errorf("%w: worktree_path %q escapes root: %v", ErrUnsafeRestore, worktreePath, nerr)
				}
				if strings.TrimSpace(s.cfg.RootDir) != "" {
					worktreePath = filepath.Join(s.cfg.RootDir, worktreePath)
				}
			}
			absWorktree, err = filepath.Abs(worktreePath)
			if err != nil {
				return MountHandle{}, fmt.Errorf("resolve worktree_path: %w", err)
			}
			absWorktree = filepath.Clean(absWorktree)
			if err := os.MkdirAll(filepath.Dir(absWorktree), 0o755); err != nil {
				return MountHandle{}, fmt.Errorf("prepare worktree parent: %w", err)
			}
			managed = true
		}

		// Create the worktree with --no-checkout so git NEVER executes repository-controlled
		// smudge/process filters or submodule recursion; materialize validated entries directly in Go.
		// Serialize per source repo so concurrent Materialize calls on the same repo never race
		// on git's .git/worktrees/*/commondir enumeration.
		wtMu := repoWorktreeLock(absRepo)
		wtMu.Lock()
		_, addErr := s.runGit(ctx, absRepo, nil, nil, "worktree", "add", "--detach", "--no-checkout", absWorktree, ref)
		wtMu.Unlock()
		if addErr != nil {
			return MountHandle{}, fmt.Errorf("git worktree add: %w", addErr)
		}
		if err := materializeValidatedTree(ctx, absRepo, absWorktree, treeEntries, s.mut.DisableNoReplaceObjects); err != nil {
			cleanupOnErr()
			return MountHandle{}, fmt.Errorf("materialize validated tree: %w", err)
		}
		// Sync the worktree index without touching the working tree or running any filters.
		if _, err := s.runGit(ctx, absWorktree, nil, nil, "read-tree", ref); err != nil {
			cleanupOnErr()
			return MountHandle{}, fmt.Errorf("git read-tree: %w", err)
		}
	}

	gitDir, commonDir, err := resolveGitDirs(absWorktree, true)
	if err != nil {
		cleanupOnErr()
		return MountHandle{}, err
	}

	// Verify git recognizes the worktree and resolve canonical path for symlink resolution.
	if _, err := s.runGit(ctx, absWorktree, nil, nil, "rev-parse", "--git-dir"); err != nil {
		cleanupOnErr()
		return MountHandle{}, fmt.Errorf("verify git worktree %q: %w", absWorktree, err)
	}
	canonWorktree := absWorktree
	if resolved, rerr := filepath.EvalSymlinks(absWorktree); rerr == nil {
		canonWorktree = filepath.Clean(resolved)
	}

	ignoreDirs := normalizeIgnoreDirs(req.IgnoreInternalDirs)
	if len(req.IgnoreInternalDirs) == 0 && len(s.cfg.DefaultIgnoreInternalDirs) > 0 {
		ignoreDirs = normalizeIgnoreDirs(s.cfg.DefaultIgnoreInternalDirs)
	}
	ignoreDirs, ignoreWarnings := mergeSnapshotIgnore(ctx, absWorktree, ignoreDirs, req.SnapshotIgnore)

	// Post-checkout / attach restore hardening on disk (device nodes, FIFOs, escaping symlinks).
	if err := validateWorktreeOnDisk(absWorktree, canonWorktree, ignoreDirs); err != nil {
		cleanupOnErr()
		return MountHandle{}, err
	}

	// Provision a Zone 1-private bare git object store (0700) strictly outside the workspace/repo,
	// with zero alternates pointing into the agent-writable workspace object store.
	privateGitDir, err = s.initPrivateObjectStore(ctx, wsID, absWorktree, absRepo, gitDir, commonDir, objectFormat)
	if err != nil {
		cleanupOnErr()
		return MountHandle{}, err
	}

	// Resolve HEAD commit OID if present (unborn repos have empty baseCommit).
	var baseCommitOID string
	if out, cerr := s.runGit(ctx, absWorktree, nil, nil, "rev-parse", "--verify", "HEAD"); cerr == nil {
		baseCommitOID = strings.TrimSpace(string(out))
	}

	// Hash the baseline working tree strictly into Zone 1's private object store.
	captured, err := captureWorkingTreeWithLedger(ctx, absWorktree, privateGitDir, objectFormat, ignoreDirs, s.mut.DisableNoReplaceObjects, s.getPlaceholderLedger())
	if err != nil {
		cleanupOnErr()
		return MountHandle{}, fmt.Errorf("capture baseline tree: %w", err)
	}
	treeOID := captured.treeOID

	now := s.now()
	privateBaseCommitOID, err := createCommitFromTree(ctx, privateGitDir, treeOID, "", ExportGitReq{
		CommitMessage: "workspace baseline",
	}, now, s.mut.DisableNoReplaceObjects)
	if err != nil {
		cleanupOnErr()
		return MountHandle{}, fmt.Errorf("commit baseline tree in private store: %w", err)
	}

	gitInternals, err := captureGitInternals(absWorktree, gitDir, commonDir)
	if err != nil {
		cleanupOnErr()
		return MountHandle{}, fmt.Errorf("capture baseline .git internals: %w", err)
	}

	baseSnapID := "snap_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	baseSnap := &snapshotRecord{
		meta: Snapshot{
			SchemaVersion:    SchemaVersionC3,
			SnapshotID:       baseSnapID,
			WorkspaceID:      wsID,
			Kind:             SnapshotKindFilesystem,
			StorageRef:       treeOID,
			TreeOID:          treeOID,
			CommitOID:        baseCommitOID,
			ObjectFormat:     objectFormat,
			GitInternalsHash: gitInternals.Digest,
			FenceToken:       req.Fence.FenceToken,
			CreatedAt:        now,
		},
		gitInternals:            gitInternals,
		symlinks:                captured.symlinks,
		files:                   captured.files,
		allTreePaths:            captured.allTreePaths,
		forbiddenGitPaths:       captured.forbiddenGitPaths,
		forbiddenBackslashPaths: captured.forbiddenBackslashPaths,
	}

	ws := &workspaceRecord{
		id:                    wsID,
		envID:                 strings.TrimSpace(req.EnvID),
		repoPath:              absRepo,
		worktreePath:          absWorktree,
		canonicalWorktreePath: canonWorktree,
		gitDir:                gitDir,
		gitCommonDir:          commonDir,
		privateGitDir:         privateGitDir,
		privateBaseCommitOID:  privateBaseCommitOID,
		objectFormat:          objectFormat,
		managedWorktree:       managed,
		boundPolicy:           boundPol,
		boundSpecHash:         boundSpecHash,
		boundSessionKey:       strings.TrimSpace(req.Fence.SessionKey),
		allowEmptyPolicy:      req.AllowEmptyPolicyForTesting,
		ignoreInternalDirs:    ignoreDirs,
		baseSnapshotID:        baseSnapID,
		latestSnapshotID:      baseSnapID,
		highestFenceToken:     req.Fence.FenceToken,
		createdAt:             now,
	}

	if s.persistsSnapshots() {
		if perr := s.pinSnapshotCommit(ctx, ws, baseSnapID, treeOID, now); perr != nil {
			cleanupOnErr()
			return MountHandle{}, fmt.Errorf("pin baseline snapshot commit: %w", perr)
		}
	}

	s.mu.Lock()
	if _, exists := s.workspaces[wsID]; exists {
		s.mu.Unlock()
		cleanupOnErr()
		return MountHandle{}, fmt.Errorf("%w: workspace %q already exists", ErrInvalidRequest, wsID)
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
			return MountHandle{}, fmt.Errorf("persist workspace manifest: %w", merr)
		}
	}

	return MountHandle{
		WorkspaceID:    wsID,
		EnvID:          ws.envID,
		WorktreePath:   absWorktree,
		RepoPath:       absRepo,
		GitDir:         gitDir,
		GitCommonDir:   commonDir,
		PrivateGitDir:  privateGitDir,
		BaseSnapshotID: baseSnapID,
		BaseCommitOID:  baseCommitOID,
		BaseTreeOID:    treeOID,
		ObjectFormat:   objectFormat,
		BoundPolicy:    boundPol,
		BoundSpecHash:  boundSpecHash,
		CreatedAt:      now,
		Warnings:       ignoreWarnings,
	}, nil
}

func (s *GitWorktreeStore) initPrivateObjectStore(ctx context.Context, wsID, absWorktree, absRepo, gitDir, commonDir, objectFormat string) (string, error) {
	fmtName, ferr := validateObjectFormat(objectFormat)
	if ferr != nil {
		return "", ferr
	}
	if fmtName == ObjectFormatSHA256 {
		if err := CheckHostGitSupportsFormat(ctx, ObjectFormatSHA256); err != nil {
			return "", err
		}
	}
	forbiddenParents := canonicalizeDirs(absWorktree, absRepo, gitDir, commonDir)
	checkOutside := func(candidate string) error {
		cands := canonicalizeDirs(candidate)
		for _, c := range cands {
			for _, f := range forbiddenParents {
				if pathWithinDir(c, f) {
					return fmt.Errorf("%w: private object store %q resolves inside workspace/repo %q", ErrUnsafeRestore, candidate, f)
				}
			}
		}
		return nil
	}

	var privDir string
	var err error
	if parent := strings.TrimSpace(s.cfg.PrivateStoreDir); parent != "" {
		absParent, aerr := filepath.Abs(parent)
		if aerr != nil {
			return "", fmt.Errorf("resolve private_store_dir: %w", aerr)
		}
		absParent = filepath.Clean(absParent)
		// Validate the longest existing ancestor via EvalSymlinks BEFORE creating or chmodding
		// anything, so a symlinked PrivateStoreDir pointing inside the workspace/repo fails closed
		// without mutating any directory inside the workspace.
		if resolvedAncestor, ok := resolveExistingAncestor(absParent); ok {
			if cerr := checkOutside(resolvedAncestor); cerr != nil {
				return "", cerr
			}
		}
		if merr := os.MkdirAll(absParent, 0o700); merr != nil {
			return "", fmt.Errorf("create private_store_dir: %w", merr)
		}
		realParent, rerr := filepath.EvalSymlinks(absParent)
		if rerr != nil {
			return "", fmt.Errorf("resolve private_store_dir symlinks: %w", rerr)
		}
		realParent = filepath.Clean(realParent)
		if cerr := checkOutside(realParent); cerr != nil {
			return "", cerr
		}
		if cerr := os.Chmod(realParent, 0o700); cerr != nil {
			return "", fmt.Errorf("chmod private_store_dir: %w", cerr)
		}
		privDir, err = os.MkdirTemp(realParent, wsID+"-*")
	} else {
		privDir, err = os.MkdirTemp("", "yoke-ws-z1-obj-*")
	}
	if err != nil {
		return "", fmt.Errorf("create private object store dir: %w", err)
	}
	privDir = filepath.Clean(privDir)
	if resolvedPriv, rerr := filepath.EvalSymlinks(privDir); rerr == nil {
		privDir = filepath.Clean(resolvedPriv)
	}
	if cerr := os.Chmod(privDir, 0o700); cerr != nil {
		_ = os.RemoveAll(privDir)
		return "", fmt.Errorf("chmod private object store dir: %w", cerr)
	}

	// Refuse any configuration whose canonical path resides inside the workspace, repo, or gitdir.
	if cerr := checkOutside(privDir); cerr != nil {
		_ = os.RemoveAll(privDir)
		return "", cerr
	}

	initFmtArgs, ferr := gitInitObjectFormatArgs(fmtName)
	if ferr != nil {
		_ = os.RemoveAll(privDir)
		return "", ferr
	}
	initArgs := append([]string{"init", "--bare", "-q"}, initFmtArgs...)
	initArgs = append(initArgs, privDir)
	if _, err := s.runGit(ctx, "", nil, nil, initArgs...); err != nil {
		_ = os.RemoveAll(privDir)
		return "", fmt.Errorf("init private bare object store: %w", err)
	}
	// Guarantee zero alternates into any workspace object store.
	_ = os.Remove(filepath.Join(privDir, "objects", "info", "alternates"))
	_ = os.Remove(filepath.Join(privDir, "objects", "info", "http-alternates"))
	return privDir, nil
}

func canonicalizeDirs(dirs ...string) []string {
	seen := make(map[string]bool, len(dirs)*2)
	var out []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		c := filepath.Clean(d)
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, d := range dirs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		add(d)
		if resolved, err := filepath.EvalSymlinks(d); err == nil {
			add(resolved)
		}
	}
	return out
}

func resolveExistingAncestor(p string) (string, bool) {
	cur := filepath.Clean(p)
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Clean(resolved), true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		cur = parent
	}
}

func pathWithinDir(candidate, dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(candidate))
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

// Snapshot validates the session lease fence fail-closed (D4.4) and captures an
// immutable git tree object into Zone 1's private object store (without mutating
// the workspace's `.git/index`, `.git/objects`, or `HEAD`) alongside a cryptographic
// inventory of `.git/` internals.
func (s *GitWorktreeStore) Snapshot(ctx context.Context, req SnapshotReq) (Snapshot, error) {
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

	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = SnapshotKindFilesystem
	}
	if kind != SnapshotKindFilesystem && kind != SnapshotKindMemory {
		return Snapshot{}, fmt.Errorf("%w: unsupported snapshot kind %q", ErrInvalidRequest, kind)
	}

	rec, err := s.captureSnapshot(ctx, ws, kind, req.Fence.FenceToken)
	if err != nil {
		return Snapshot{}, err
	}
	return rec.meta, nil
}

// Fork is part of the canonical Contract C3 WorkspaceStore interface and is
// deferred past v1.
func (s *GitWorktreeStore) Fork(_ context.Context, _ ForkReq) (Workspace, error) {
	return Workspace{}, fmt.Errorf("WorkspaceStore.Fork: %w", ErrNotImplemented)
}

// Diff computes a git-based diff between base and candidate snapshots strictly in
// Zone 1's private object store and enforces the workspace's bound Layer 4 PathPolicy
// fail-closed (D4.5). When CandidateSnapshotID is empty, Diff atomically captures a
// new snapshot first and returns its CandidateSnapshotID and CandidateTreeOID so
// ExportGit can promote that exact verified tree object without TOCTOU.
func (s *GitWorktreeStore) Diff(ctx context.Context, req DiffReq) (DiffReport, error) {
	return s.diffInternal(ctx, req, true)
}

func (s *GitWorktreeStore) diffInternal(ctx context.Context, req DiffReq, emitEvent bool) (DiffReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rep := DiffReport{
		WorkspaceID:         strings.TrimSpace(req.WorkspaceID),
		BaseSnapshotID:      strings.TrimSpace(req.BaseSnapshotID),
		CandidateSnapshotID: strings.TrimSpace(req.CandidateSnapshotID),
	}

	failClosed := func(cause error) (DiffReport, error) {
		if s.mut.DisableFailClosed {
			rep.Blocked = false
			rep.Error = ""
			return rep, nil
		}
		rep.Blocked = true
		if cause != nil {
			rep.Error = cause.Error()
		}
		if len(rep.Violations) == 0 && cause != nil {
			rep.Violations = append(rep.Violations, Violation{
				Path:   ".",
				Policy: "denied_paths",
				Action: "fail_closed",
				Detail: cause.Error(),
			})
		}
		if emitEvent {
			s.emitPromoteRejected(req.EventSink, rep, req.EventMeta)
		}
		return rep, cause
	}

	if err := ctx.Err(); err != nil {
		return failClosed(err)
	}

	ws, err := s.getWorkspace(req.WorkspaceID)
	if err != nil {
		return failClosed(err)
	}

	// Enforce the compiled PathPolicy (+ SpecHash) bound at Materialize.
	// An omitted/zero request policy automatically uses ws.boundPolicy (never fails open);
	// any non-zero request policy or spec hash that differs from the bound policy fails closed.
	effectivePolicy := ws.boundPolicy
	if !req.Policy.IsZero() && !req.Policy.Equal(ws.boundPolicy) {
		return failClosed(fmt.Errorf("%w: request policy differs from bound workspace policy", ErrPolicyMismatch))
	}
	if reqHash := strings.TrimSpace(req.SpecHash); reqHash != "" && ws.boundSpecHash != "" && reqHash != ws.boundSpecHash {
		return failClosed(fmt.Errorf("%w: request spec_hash %q != bound spec_hash %q", ErrPolicyMismatch, reqHash, ws.boundSpecHash))
	}

	baseID := rep.BaseSnapshotID
	if baseID == "" {
		baseID = ws.baseSnapshotID
		rep.BaseSnapshotID = baseID
	}
	baseSnap, err := s.getSnapshot(ws.id, baseID)
	if err != nil {
		return failClosed(err)
	}
	rep.BaseTreeOID = baseSnap.meta.TreeOID

	var candSnap *snapshotRecord
	if rep.CandidateSnapshotID != "" {
		candSnap, err = s.getSnapshot(ws.id, rep.CandidateSnapshotID)
		if err != nil {
			return failClosed(err)
		}
	} else {
		// Capturing a live candidate snapshot requires valid lease fencing (D4.4 fail-closed default).
		if ferr := s.validateFence(ctx, ws, req.Fence, true); ferr != nil {
			rep.Blocked = true
			rep.Error = ferr.Error()
			return rep, ferr
		}
		candSnap, err = s.captureSnapshot(ctx, ws, SnapshotKindFilesystem, req.Fence.FenceToken)
		if err != nil {
			return failClosed(err)
		}
		rep.CandidateSnapshotID = candSnap.meta.SnapshotID
	}
	rep.CandidateTreeOID = candSnap.meta.TreeOID

	diffGitDir := ws.privateGitDir
	if diffGitDir == "" {
		return failClosed(fmt.Errorf("workspace %q missing Zone 1 private object store", ws.id))
	}
	wsFormat, ferr := validateObjectFormat(ws.objectFormat)
	if ferr != nil {
		return failClosed(fmt.Errorf("workspace %q invalid object format: %w", ws.id, ferr))
	}
	if baseSnap.meta.ObjectFormat != "" && baseSnap.meta.ObjectFormat != wsFormat {
		return failClosed(fmt.Errorf("%w: base snapshot %q format %q != workspace format %q",
			ErrObjectFormatMismatch, baseSnap.meta.SnapshotID, baseSnap.meta.ObjectFormat, wsFormat))
	}
	if candSnap.meta.ObjectFormat != "" && candSnap.meta.ObjectFormat != wsFormat {
		return failClosed(fmt.Errorf("%w: candidate snapshot %q format %q != workspace format %q",
			ErrObjectFormatMismatch, candSnap.meta.SnapshotID, candSnap.meta.ObjectFormat, wsFormat))
	}
	if !isValidHexOID(baseSnap.meta.TreeOID, wsFormat) {
		return failClosed(fmt.Errorf("%w: base tree OID %q does not match object format %q",
			ErrObjectFormatMismatch, baseSnap.meta.TreeOID, wsFormat))
	}
	if !isValidHexOID(candSnap.meta.TreeOID, wsFormat) {
		return failClosed(fmt.Errorf("%w: candidate tree OID %q does not match object format %q",
			ErrObjectFormatMismatch, candSnap.meta.TreeOID, wsFormat))
	}

	// Fail-closed integrity check: verify both tree objects in Zone 1's private store
	// and verify the workspace git repository itself has not been corrupted.
	if err := verifyTreeObject(ctx, diffGitDir, baseSnap.meta.TreeOID, s.mut.DisableNoReplaceObjects); err != nil {
		return failClosed(fmt.Errorf("verify base tree %q: %w", baseSnap.meta.TreeOID, err))
	}
	if err := verifyTreeObject(ctx, diffGitDir, candSnap.meta.TreeOID, s.mut.DisableNoReplaceObjects); err != nil {
		return failClosed(fmt.Errorf("verify candidate tree %q: %w", candSnap.meta.TreeOID, err))
	}
	if !ws.isShadowGitDir {
		if _, err := s.runGit(ctx, ws.worktreePath, nil, nil, "rev-parse", "--git-dir"); err != nil {
			return failClosed(fmt.Errorf("verify git worktree state: %w", err))
		}
	}

	// Compute git diff-tree strictly in Zone 1's private object store with rename detection (-M)
	// and NUL-delimited output (-z). GIT_NO_REPLACE_OBJECTS=1 is enforced in runGit.
	rawOut, err := s.runGit(ctx, "", []string{"GIT_DIR=" + diffGitDir}, nil,
		"diff-tree", "-r", "-M", "-z", "--raw", "--no-abbrev", baseSnap.meta.TreeOID, candSnap.meta.TreeOID)
	if err != nil {
		return failClosed(fmt.Errorf("git diff-tree: %w", err))
	}

	entries, err := parseDiffTreeRawZ(rawOut)
	if err != nil {
		return failClosed(fmt.Errorf("parse diff-tree output: %w", err))
	}

	var changes []FileChange
	var violations []Violation
	seenViol := make(map[string]bool)

	addViol := func(v Violation) {
		key := strings.Join([]string{v.Path, v.OldPath, v.Policy, v.Action, v.Target}, "|")
		if seenViol[key] {
			return
		}
		seenViol[key] = true
		violations = append(violations, v)
	}

	for _, e := range entries {
		switch {
		case strings.HasPrefix(e.status, "R"):
			if s.mut.DisableRenameCheck {
				continue
			}
			changes = append(changes, FileChange{
				Path:    e.path2,
				OldPath: e.path1,
				Action:  "rename",
				OldMode: e.oldMode,
				NewMode: e.newMode,
				OldOID:  e.oldOID,
				NewOID:  e.newOID,
			})
			if pol, ok := effectivePolicy.Classify(e.path1); !ok {
				addViol(Violation{
					Path:    e.path1,
					OldPath: e.path1,
					Policy:  pol,
					Action:  "rename",
					Detail:  fmt.Sprintf("renamed protected path %q -> %q", e.path1, e.path2),
				})
			}
			if pol, ok := effectivePolicy.Classify(e.path2); !ok {
				addViol(Violation{
					Path:    e.path2,
					OldPath: e.path1,
					Policy:  pol,
					Action:  "rename",
					Detail:  fmt.Sprintf("renamed into protected path %q -> %q", e.path1, e.path2),
				})
			}
			if e.newMode == "120000" && !s.mut.DisableSymlinkCheck {
				if verr := s.checkSymlinkEntry(ctx, ws, candSnap, e.path2, e.newOID, effectivePolicy, addViol); verr != nil {
					return failClosed(verr)
				}
			}

		case strings.HasPrefix(e.status, "C"):
			changes = append(changes, FileChange{
				Path:    e.path2,
				OldPath: e.path1,
				Action:  "add",
				OldMode: e.oldMode,
				NewMode: e.newMode,
				OldOID:  e.oldOID,
				NewOID:  e.newOID,
			})
			if pol, ok := effectivePolicy.Classify(e.path2); !ok {
				addViol(Violation{
					Path:    e.path2,
					OldPath: e.path1,
					Policy:  pol,
					Action:  "add",
				})
			}
			if e.newMode == "120000" && !s.mut.DisableSymlinkCheck {
				if verr := s.checkSymlinkEntry(ctx, ws, candSnap, e.path2, e.newOID, effectivePolicy, addViol); verr != nil {
					return failClosed(verr)
				}
			}

		case e.status == "M" && e.oldOID == e.newOID && e.oldMode != e.newMode:
			if s.mut.DisableModeCheck {
				continue
			}
			changes = append(changes, FileChange{
				Path:    e.path1,
				Action:  "mode_change",
				OldMode: e.oldMode,
				NewMode: e.newMode,
				OldOID:  e.oldOID,
				NewOID:  e.newOID,
			})
			if pol, ok := effectivePolicy.Classify(e.path1); !ok {
				addViol(Violation{
					Path:   e.path1,
					Policy: pol,
					Action: "mode_change",
					Detail: fmt.Sprintf("mode changed %s -> %s", e.oldMode, e.newMode),
				})
			}

		default:
			action := diffStatusToAction(e.status, e.newMode)
			fc := FileChange{
				Path:    e.path1,
				Action:  action,
				OldMode: e.oldMode,
				NewMode: e.newMode,
				OldOID:  e.oldOID,
				NewOID:  e.newOID,
			}
			if e.newMode == "120000" {
				if tgt, ok := candSnap.symlinks[e.path1]; ok {
					fc.Target = tgt
				}
			}
			changes = append(changes, fc)

			if pol, ok := effectivePolicy.Classify(e.path1); !ok {
				addViol(Violation{
					Path:   e.path1,
					Policy: pol,
					Action: action,
					Target: fc.Target,
				})
			}
			if e.newMode == "120000" && !s.mut.DisableSymlinkCheck {
				if verr := s.checkSymlinkEntry(ctx, ws, candSnap, e.path1, e.newOID, effectivePolicy, addViol); verr != nil {
					return failClosed(verr)
				}
			}
		}
	}

	// Re-evaluate ALL symlinks in the candidate snapshot whenever the symlink set changed
	// (adding, modifying, or deleting any symlink can retarget an unmodified pre-existing
	// symlink via intermediate symlink depth-shift).
	if !s.mut.DisableSymlinkCheck && !maps.Equal(baseSnap.symlinks, candSnap.symlinks) {
		symKeys := make([]string, 0, len(candSnap.symlinks))
		for k := range candSnap.symlinks {
			symKeys = append(symKeys, k)
		}
		sort.Strings(symKeys)
		for _, linkPath := range symKeys {
			if verr := s.checkSymlinkEntry(ctx, ws, candSnap, linkPath, "", effectivePolicy, addViol); verr != nil {
				return failClosed(verr)
			}
		}
	}

	// Report any backslash-bearing paths found in the working tree unconditionally.
	if len(candSnap.forbiddenBackslashPaths) > 0 {
		bKeys := make([]string, 0, len(candSnap.forbiddenBackslashPaths))
		for k := range candSnap.forbiddenBackslashPaths {
			bKeys = append(bKeys, k)
		}
		sort.Strings(bKeys)
		for _, rel := range bKeys {
			action := candSnap.forbiddenBackslashPaths[rel]
			addViol(Violation{
				Path:   rel,
				Policy: "denied_paths",
				Action: action,
				Detail: "forbidden backslash path in working tree",
			})
			changes = append(changes, FileChange{
				Path:   rel,
				Action: action,
			})
		}
	}

	// Check `.git/` internals unconditionally (policy: "denied_paths"), including
	// refs/**, packed-refs, HEAD, shallow, objects/info/{alternates,http-alternates},
	// hooks/**, info/**, config, and working-tree `.GIT`/NTFS/HFS `.git` variants.
	if !s.mut.DisableGitInternalsCheck {
		s.mu.RLock()
		var allowedExported map[string]gitInternalEntry
		if len(ws.exportedGitEntries) > 0 {
			allowedExported = make(map[string]gitInternalEntry, len(ws.exportedGitEntries))
			maps.Copy(allowedExported, ws.exportedGitEntries)
		}
		baseGitInternals := baseSnap.gitInternals
		candGitInternals := candSnap.gitInternals
		s.mu.RUnlock()

		gitViols, gerr := diffGitInternals(baseGitInternals, candGitInternals, allowedExported)
		if gerr != nil {
			return failClosed(fmt.Errorf("diff .git internals: %w", gerr))
		}
		for _, v := range gitViols {
			addViol(v)
			changes = append(changes, FileChange{
				Path:   v.Path,
				Action: v.Action,
				Target: v.Target,
			})
		}
		if len(candSnap.forbiddenGitPaths) > 0 {
			gKeys := make([]string, 0, len(candSnap.forbiddenGitPaths))
			for k := range candSnap.forbiddenGitPaths {
				gKeys = append(gKeys, k)
			}
			sort.Strings(gKeys)
			for _, rel := range gKeys {
				action := candSnap.forbiddenGitPaths[rel]
				addViol(Violation{
					Path:   rel,
					Policy: "denied_paths",
					Action: action,
					Detail: "forbidden .git path variant in working tree",
				})
				changes = append(changes, FileChange{
					Path:   rel,
					Action: action,
				})
			}
		}
	}

	for i := range changes {
		if IsExecutableHarnessConfigChange(changes[i]) {
			changes[i].Labels = append(changes[i].Labels, LabelExecutableHarnessConfig)
		}
	}

	sortChanges(changes)
	sortViolations(violations)
	rep.Changes = changes
	rep.Violations = violations
	rep.Blocked = len(violations) > 0

	if req.IncludePatch {
		limit := req.MaxPatchBytes
		if limit <= 0 {
			limit = DefaultMaxPatchBytes
		}
		patchBytes, truncated, perr := s.runGitBoundedOutput(ctx, "", []string{"GIT_DIR=" + diffGitDir}, limit,
			"diff-tree", "-r", "-M", "-p", "--no-textconv", "--no-ext-diff", baseSnap.meta.TreeOID, candSnap.meta.TreeOID)
		if perr != nil {
			return failClosed(fmt.Errorf("git diff-tree patch: %w", perr))
		}
		if truncated {
			patchBytes = trimIncompleteUTF8Suffix(patchBytes)
			rep.Patch = string(patchBytes) + fmt.Sprintf("\n... [patch truncated at %d bytes]\n", limit)
			rep.PatchTruncated = true
		} else {
			rep.Patch = string(patchBytes)
		}
	}

	if rep.Blocked && emitEvent {
		s.emitPromoteRejected(req.EventSink, rep, req.EventMeta)
	}
	return rep, nil
}

// ExportGit enforces lease fencing (D4.4), runs the Layer 4 pre-promote Diff gate
// fail-closed against the workspace's bound PathPolicy, and exports the EXACT verified
// snapshot git tree object from Zone 1's private object store without EVER re-reading
// the live working directory after Diff (zero TOCTOU).
//
// At I1 and wherever the workspace repository's `.git/objects/` is agent-writable,
// ExportFormatBundle and ExportFormatPatch are the authoritative tamper-proof
// artifacts (produced strictly from Zone 1's private store); ExportFormatBranch is
// a convenience ref update into the workspace repository.
func (s *GitWorktreeStore) ExportGit(ctx context.Context, req ExportGitReq) (ExportResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ExportResult{}, err
	}

	ws, err := s.getWorkspace(req.WorkspaceID)
	if err != nil {
		return ExportResult{}, err
	}

	// 1. Validate session lease fence fail-closed before reading or exporting (D4.4).
	if err := s.validateFence(ctx, ws, req.Fence, true); err != nil {
		return ExportResult{}, err
	}

	format := req.Format
	if format == "" {
		format = ExportFormatBranch
	}
	var targetRef string
	switch format {
	case ExportFormatBranch:
		targetRef = strings.TrimSpace(req.TargetRef)
		if targetRef == "" {
			return ExportResult{}, fmt.Errorf("%w: target_ref is required for branch export", ErrInvalidRequest)
		}
		if !strings.HasPrefix(targetRef, "refs/") {
			targetRef = "refs/heads/" + targetRef
		}
		if _, rerr := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "check-ref-format", targetRef); rerr != nil {
			return ExportResult{}, fmt.Errorf("%w: invalid target_ref %q", ErrInvalidRequest, targetRef)
		}
	case ExportFormatPatch:
		// No target ref required.
	case ExportFormatBundle:
		if strings.TrimSpace(req.BundlePath) == "" {
			return ExportResult{}, fmt.Errorf("%w: bundle_path is required for bundle export", ErrInvalidRequest)
		}
	default:
		return ExportResult{}, fmt.Errorf("%w: unsupported export format %q", ErrInvalidRequest, format)
	}

	// 2. Always verify promotion against the immutable baseline recorded at Materialize.
	// Reject any attempt to supply a different BaseSnapshotID (prevents smuggling
	// unauthorized mutations from an intermediate dirty snapshot onto the baseline).
	if reqBase := strings.TrimSpace(req.BaseSnapshotID); reqBase != "" && reqBase != ws.baseSnapshotID {
		rep := DiffReport{
			WorkspaceID:         ws.id,
			BaseSnapshotID:      reqBase,
			CandidateSnapshotID: strings.TrimSpace(req.CandidateSnapshotID),
			Blocked:             true,
			Error:               fmt.Sprintf("export base_snapshot_id %q must match workspace baseline %q", reqBase, ws.baseSnapshotID),
			Violations: []Violation{{
				Path:   ".",
				Policy: "denied_paths",
				Action: "fail_closed",
				Detail: fmt.Sprintf("export base_snapshot_id %q does not match immutable baseline %q", reqBase, ws.baseSnapshotID),
			}},
		}
		s.emitPromoteRejected(req.EventSink, rep, req.EventMeta)
		return ExportResult{
			WorkspaceID:         ws.id,
			BaseSnapshotID:      reqBase,
			CandidateSnapshotID: rep.CandidateSnapshotID,
			TargetRef:           targetRef,
			Format:              format,
			Diff:                rep,
		}, fmt.Errorf("%w: %w: base_snapshot_id %q must match workspace baseline %q", ErrPromotionRejected, ErrInvalidRequest, reqBase, ws.baseSnapshotID)
	}

	// Run Diff gate on the pinned or freshly-captured immutable candidate snapshot against ws.baseSnapshotID.
	diffRep, diffErr := s.diffInternal(ctx, DiffReq{
		WorkspaceID:         req.WorkspaceID,
		BaseSnapshotID:      ws.baseSnapshotID,
		CandidateSnapshotID: req.CandidateSnapshotID,
		Policy:              req.Policy,
		SpecHash:            req.SpecHash,
		Fence:               req.Fence,
		EventSink:           req.EventSink,
		EventMeta:           req.EventMeta,
	}, false)

	res := ExportResult{
		WorkspaceID:         ws.id,
		BaseSnapshotID:      diffRep.BaseSnapshotID,
		CandidateSnapshotID: diffRep.CandidateSnapshotID,
		VerifiedTreeOID:     diffRep.CandidateTreeOID,
		TargetRef:           targetRef,
		Format:              format,
		Diff:                diffRep,
	}

	if diffErr != nil {
		if errors.Is(diffErr, ErrStaleFence) {
			return res, diffErr
		}
		s.emitPromoteRejected(req.EventSink, diffRep, req.EventMeta)
		return res, fmt.Errorf("%w: %w", ErrPromotionRejected, diffErr)
	}
	if diffRep.Blocked || len(diffRep.Violations) > 0 {
		s.emitPromoteRejected(req.EventSink, diffRep, req.EventMeta)
		return res, fmt.Errorf("%w: %d violation(s)", ErrPromotionRejected, len(diffRep.Violations))
	}
	s.markSnapshotPinned(diffRep.CandidateSnapshotID)
	if !req.AllowHarnessConfig {
		var hcPaths []string
		for _, ch := range diffRep.Changes {
			if HasExecutableHarnessConfigLabel(ch) {
				hcPaths = append(hcPaths, ch.Path)
				diffRep.Violations = append(diffRep.Violations, Violation{
					Path:    ch.Path,
					OldPath: ch.OldPath,
					Policy:  LabelExecutableHarnessConfig,
					Action:  ch.Action,
					Target:  ch.Target,
					Detail:  "executable harness config path requires --allow-harness-config to promote",
				})
			}
		}
		if len(hcPaths) > 0 {
			sortViolations(diffRep.Violations)
			diffRep.Blocked = true
			diffRep.Error = fmt.Sprintf("refusing to promote executable harness config path(s) [%s] without --allow-harness-config", strings.Join(hcPaths, ", "))
			res.Diff = diffRep
			s.emitPromoteRejected(req.EventSink, diffRep, req.EventMeta)
			return res, fmt.Errorf("%w: %s", ErrPromotionRejected, diffRep.Error)
		}
	}
	if strings.TrimSpace(diffRep.CandidateTreeOID) == "" {
		diffRep.Blocked = true
		diffRep.Error = "missing verified candidate tree OID"
		res.Diff = diffRep
		s.emitPromoteRejected(req.EventSink, diffRep, req.EventMeta)
		return res, fmt.Errorf("%w: missing verified candidate tree OID", ErrPromotionRejected)
	}

	// 3. Re-validate lease fence right before mutating refs/exporting (D4.4).
	if err := s.validateFence(ctx, ws, req.Fence, true); err != nil {
		return res, err
	}

	baseSnap, err := s.getSnapshot(ws.id, diffRep.BaseSnapshotID)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrPromotionRejected, err)
	}

	// 4. Export directly from Zone 1's private immutable git tree OID (ZERO live worktree reads!).
	now := s.now()
	switch format {
	case ExportFormatPatch:
		patchBytes, perr := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil,
			"diff-tree", "-p", "--binary", baseSnap.meta.TreeOID, diffRep.CandidateTreeOID)
		if perr != nil {
			return res, fmt.Errorf("export patch from private store tree %s: %w", diffRep.CandidateTreeOID, perr)
		}
		res.Patch = string(patchBytes)
		res.ExportedAt = now
		return res, nil

	case ExportFormatBundle:
		bundleRef := strings.TrimSpace(req.TargetRef)
		if bundleRef == "" {
			bundleRef = "refs/heads/promoted"
		} else if !strings.HasPrefix(bundleRef, "refs/") {
			bundleRef = "refs/heads/" + bundleRef
		}
		if _, rerr := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "check-ref-format", bundleRef); rerr != nil {
			return res, fmt.Errorf("%w: invalid target_ref %q", ErrInvalidRequest, bundleRef)
		}
		if strings.ContainsRune(req.BundlePath, 0) {
			return res, fmt.Errorf("%w: bundle_path contains NUL byte", ErrInvalidRequest)
		}
		absBundle, aerr := filepath.Abs(req.BundlePath)
		if aerr != nil {
			return res, fmt.Errorf("resolve bundle_path: %w", aerr)
		}
		if merr := os.MkdirAll(filepath.Dir(absBundle), 0o700); merr != nil {
			return res, fmt.Errorf("create bundle parent dir: %w", merr)
		}
		bundleFile, oerr := os.OpenFile(absBundle, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if oerr != nil {
			if errors.Is(oerr, os.ErrExist) {
				return res, fmt.Errorf("%w: %s", ErrBundleExists, absBundle)
			}
			return res, fmt.Errorf("create bundle file %q: %w", absBundle, oerr)
		}
		committed := false
		defer func() {
			if !committed {
				_ = bundleFile.Close()
				_ = os.Remove(absBundle)
			}
		}()

		// Serialize private-store ref/HEAD mutations per workspace so concurrent bundle
		// exports never contaminate each other's HEAD or bundle refs.
		ws.exportMu.Lock()
		defer ws.exportMu.Unlock()

		commitOID, cerr := createCommitFromTree(ctx, ws.privateGitDir, diffRep.CandidateTreeOID, ws.privateBaseCommitOID, req, now, s.mut.DisableNoReplaceObjects)
		if cerr != nil {
			return res, fmt.Errorf("commit verified tree %s in private store: %w", diffRep.CandidateTreeOID, cerr)
		}
		if _, uerr := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "--no-deref", bundleRef, commitOID); uerr != nil {
			return res, fmt.Errorf("create export ref in private store: %w", uerr)
		}
		defer func() {
			_, _ = runGit(context.Background(), "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "-d", bundleRef)
		}()
		if _, serr := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "symbolic-ref", "HEAD", bundleRef); serr != nil {
			return res, fmt.Errorf("point private HEAD to export ref: %w", serr)
		}

		// Bundle HEAD + export ref from Zone 1's private store into stdout and write
		// directly into the O_EXCL-reserved file (atomic no-overwrite, zero TOCTOU).
		bundleBytes, berr := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "bundle", "create", "-q", "-", "HEAD", bundleRef)
		if berr != nil {
			return res, fmt.Errorf("git bundle create from private store: %w", berr)
		}
		if verr := verifyBundleObjectFormat(bundleBytes, ws.objectFormat); verr != nil {
			return res, fmt.Errorf("verify exported bundle object format: %w", verr)
		}
		if _, werr := bundleFile.Write(bundleBytes); werr != nil {
			return res, fmt.Errorf("write bundle file %q: %w", absBundle, werr)
		}
		if serr := bundleFile.Sync(); serr != nil {
			return res, fmt.Errorf("sync bundle file %q: %w", absBundle, serr)
		}
		if cerr := bundleFile.Close(); cerr != nil {
			return res, fmt.Errorf("close bundle file %q: %w", absBundle, cerr)
		}
		committed = true
		res.CommitOID = commitOID
		res.TargetRef = bundleRef
		res.BundlePath = absBundle
		res.ExportedAt = now
		return res, nil

	case ExportFormatBranch:
		ws.exportMu.Lock()
		defer ws.exportMu.Unlock()

		// Refuse to write through a symbolic ref at targetRef (prevents redirecting a branch export onto refs/heads/main).
		if _, symErr := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.gitDir}, nil, "symbolic-ref", "--quiet", targetRef); symErr == nil {
			return res, fmt.Errorf("%w: target_ref %q is a symbolic ref", ErrPromotionRejected, targetRef)
		}

		// Transfer the Zone 1-verified objects from privateGitDir into ws.gitDir via an
		// ephemeral self-contained bundle, then build the convenience branch commit on top
		// of the workspace repo's baseCommitOID.
		if terr := s.transferTreeToWorkspaceRepo(ctx, ws, diffRep.CandidateTreeOID, now); terr != nil {
			return res, fmt.Errorf("transfer verified tree %s to workspace repo: %w", diffRep.CandidateTreeOID, terr)
		}
		commitOID, cerr := createCommitFromTree(ctx, ws.gitDir, diffRep.CandidateTreeOID, baseSnap.meta.CommitOID, req, now, s.mut.DisableNoReplaceObjects)
		if cerr != nil {
			return res, fmt.Errorf("commit verified tree %s: %w", diffRep.CandidateTreeOID, cerr)
		}
		if _, uerr := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.gitDir}, nil, "update-ref", "--no-deref", targetRef, commitOID); uerr != nil {
			return res, fmt.Errorf("update ref %q: %w", targetRef, uerr)
		}
		// Record the exact `.git/refs/...` entries legitimately written by ExportFormatBranch
		// without mutating the immutable baseline snapshot, so both pre-export snapshots and
		// subsequent Diff calls on the same workspace succeed while still catching any ref tampering.
		if exportedEntries, rerr := captureExportedGitRefEntries(ws.worktreePath, ws.gitDir, ws.gitCommonDir, targetRef); rerr == nil && len(exportedEntries) > 0 {
			s.mu.Lock()
			if ws.exportedGitEntries == nil {
				ws.exportedGitEntries = make(map[string]gitInternalEntry, len(exportedEntries))
			}
			maps.Copy(ws.exportedGitEntries, exportedEntries)
			s.mu.Unlock()
			if s.persistsSnapshots() {
				_ = s.saveWorkspaceManifest(ws.id)
			}
		}
		res.CommitOID = commitOID
		res.ExportedAt = now
		return res, nil
	}

	return res, fmt.Errorf("%w: unsupported export format %q", ErrInvalidRequest, format)
}

func (s *GitWorktreeStore) transferTreeToWorkspaceRepo(ctx context.Context, ws *workspaceRecord, treeOID string, now time.Time) error {
	if err := verifyStoreObjectFormat(ctx, ws.privateGitDir, ws.objectFormat, s.mut.DisableNoReplaceObjects); err != nil {
		return err
	}
	if err := verifyStoreObjectFormat(ctx, ws.gitDir, ws.objectFormat, s.mut.DisableNoReplaceObjects); err != nil {
		return err
	}
	tmpCommit, err := createCommitFromTree(ctx, ws.privateGitDir, treeOID, "", ExportGitReq{
		CommitMessage: "transfer verified snapshot",
	}, now, s.mut.DisableNoReplaceObjects)
	if err != nil {
		return err
	}
	tmpRef := "refs/yoke-transfer/" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", tmpRef, tmpCommit); err != nil {
		return err
	}
	defer func() {
		_, _ = runGit(context.Background(), "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "-d", tmpRef)
	}()

	tmpDir, err := os.MkdirTemp("", "yoke-ws-xfer-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	bndPath := filepath.Join(tmpDir, "verified.bundle")
	if _, err := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "bundle", "create", bndPath, tmpRef); err != nil {
		return err
	}
	if _, err := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.gitDir}, nil, "bundle", "unbundle", bndPath); err != nil {
		return err
	}
	return nil
}

// Cleanup removes a managed worktree, Zone 1-private object store, and persisted manifest
// created by Materialize and unregisters the workspace. It is idempotent and also cleans
// persisted private stores/manifests on disk when the workspace has not yet been rehydrated
// into memory (for example, right after a daemon restart) or when a manifest is corrupt.
func (s *GitWorktreeStore) Cleanup(ctx context.Context, workspaceID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	wsID := strings.TrimSpace(workspaceID)
	if wsID == "" {
		return nil
	}
	if s.persistsSnapshots() {
		_ = s.ensureLoaded(wsID)
	}
	s.mu.Lock()
	ws, ok := s.workspaces[wsID]
	if ok {
		delete(s.workspaces, wsID)
		for sid, snap := range s.snapshots {
			if snap.meta.WorkspaceID == wsID {
				delete(s.snapshots, sid)
			}
		}
	}
	var privateGitDir string
	if ok {
		privateGitDir = strings.TrimSpace(ws.privateGitDir)
	} else {
		privateGitDir = s.readPersistedPrivateGitDirForCleanup(wsID)
	}
	var firstErr error
	if mp := s.manifestPath(wsID); mp != "" {
		if rerr := os.Remove(mp); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			firstErr = rerr
		}
	}
	s.mu.Unlock()

	if privateGitDir != "" {
		if err := os.RemoveAll(privateGitDir); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	if err := s.cleanupOrphanPrivateStoreEntries(wsID); err != nil && firstErr == nil {
		firstErr = err
	}
	if !ok {
		return firstErr
	}
	if ws.managedWorktree {
		wtMu := repoWorktreeLock(ws.repoPath)
		wtMu.Lock()
		_, _ = runGit(ctx, ws.repoPath, nil, nil, "worktree", "remove", "--force", ws.worktreePath)
		wtMu.Unlock()
		if err := os.RemoveAll(ws.worktreePath); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close releases in-memory workspace registrations. When snapshot persistence is disabled
// (the default), it also cleans up all managed worktrees and Zone 1-private object stores.
// When SetPersistSnapshots(true) is enabled, Zone 1 private object stores and manifests remain
// on disk across daemon restarts so local workspaces rehydrate cleanly.
func (s *GitWorktreeStore) Close(ctx context.Context) error {
	persist := s.persistsSnapshots()
	persistSnapshotsByStore.Delete(s)
	if persist {
		s.mu.Lock()
		s.workspaces = make(map[string]*workspaceRecord)
		s.snapshots = make(map[string]*snapshotRecord)
		s.mu.Unlock()
		return nil
	}
	s.mu.RLock()
	ids := make([]string, 0, len(s.workspaces))
	for id := range s.workspaces {
		ids = append(ids, id)
	}
	s.mu.RUnlock()

	var firstErr error
	for _, id := range ids {
		if err := s.Cleanup(ctx, id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// DirSnapshotEntry describes one regular file or symlink captured from a non-git directory.
type DirSnapshotEntry struct {
	Data          []byte
	Mode          fs.FileMode
	IsSymlink     bool
	SymlinkTarget string
}

// DiffDirectorySnapshots runs the canonical git-tree Diff engine (git hash-object,
// git update-index, git write-tree, git diff-tree -r -M -z, symlink resolution,
// mode checks, rename checks, and fail-closed PathPolicy evaluation) on a non-git
// directory using an ephemeral Zone 1-private bare git object store removed before return.
func DiffDirectorySnapshots(
	ctx context.Context,
	workRoot string,
	baseEntries map[string]DirSnapshotEntry,
	policy PathPolicy,
	ignoreInternalDirs []string,
) (DiffReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	canonPol := policy.Canonical()
	if canonPol.IsEmpty() {
		return DiffReport{
			Blocked: true,
			Error:   ErrPolicyUnbound.Error(),
			Violations: []Violation{{
				Path:   ".",
				Policy: "denied_paths",
				Action: "fail_closed",
				Detail: "non-empty PathPolicy is required for DiffDirectorySnapshots",
			}},
		}, fmt.Errorf("%w: non-empty Policy is required", ErrPolicyUnbound)
	}

	absRoot, err := filepath.Abs(workRoot)
	if err != nil {
		return DiffReport{Blocked: true, Error: err.Error()}, err
	}
	absRoot = filepath.Clean(absRoot)
	canonRoot := absRoot
	if resolved, rerr := filepath.EvalSymlinks(absRoot); rerr == nil {
		canonRoot = filepath.Clean(resolved)
	}

	tmpGit, err := os.MkdirTemp("", "yoke-ws-shadow-git-*")
	if err != nil {
		return DiffReport{Blocked: true, Error: err.Error()}, err
	}
	defer func() { _ = os.RemoveAll(tmpGit) }()
	_ = os.Chmod(tmpGit, 0o700)

	shadowFormat := ObjectFormatSHA1
	shadowInitFmtArgs, ferr := gitInitObjectFormatArgs(shadowFormat)
	if ferr != nil {
		return DiffReport{Blocked: true, Error: ferr.Error()}, ferr
	}
	shadowInitArgs := append([]string{"init", "--bare", "-q"}, shadowInitFmtArgs...)
	shadowInitArgs = append(shadowInitArgs, tmpGit)
	if _, err := runGit(ctx, "", nil, nil, shadowInitArgs...); err != nil {
		return DiffReport{Blocked: true, Error: err.Error()}, fmt.Errorf("init shadow gitdir: %w", err)
	}

	baseTreeOID, baseSymlinks, baseFiles, baseTreePaths, err := writeEntriesToGitTree(ctx, tmpGit, shadowFormat, baseEntries)
	if err != nil {
		return DiffReport{Blocked: true, Error: err.Error()}, fmt.Errorf("build base tree: %w", err)
	}

	baseInternals := &gitInternalsInventory{
		Entries: make(map[string]gitInternalEntry),
	}
	baseInternals.Digest = digestGitInternals(baseInternals.Entries)

	wsID := "ws_dir_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	baseSnapID := "snap_base_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ephemeralFence := LeaseFence{
		SessionKey: "dir-snapshot:" + wsID,
		HolderID:   "diff-directory-snapshots",
		FenceToken: 1,
	}
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		FenceValidator: FenceValidatorFunc(func(_ context.Context, got LeaseFence) error {
			if got.SessionKey != ephemeralFence.SessionKey || got.HolderID != ephemeralFence.HolderID || got.FenceToken != ephemeralFence.FenceToken {
				return ErrStaleFence
			}
			return nil
		}),
	})
	now := st.now()

	st.mu.Lock()
	st.workspaces[wsID] = &workspaceRecord{
		id:                    wsID,
		repoPath:              tmpGit,
		worktreePath:          absRoot,
		canonicalWorktreePath: canonRoot,
		gitDir:                tmpGit,
		gitCommonDir:          tmpGit,
		privateGitDir:         tmpGit,
		objectFormat:          shadowFormat,
		isShadowGitDir:        true,
		boundPolicy:           canonPol,
		boundSessionKey:       ephemeralFence.SessionKey,
		allowEmptyPolicy:      false,
		ignoreInternalDirs:    normalizeIgnoreDirs(ignoreInternalDirs),
		baseSnapshotID:        baseSnapID,
		latestSnapshotID:      baseSnapID,
		createdAt:             now,
	}
	st.snapshots[baseSnapID] = &snapshotRecord{
		meta: Snapshot{
			SchemaVersion:    SchemaVersionC3,
			SnapshotID:       baseSnapID,
			WorkspaceID:      wsID,
			Kind:             SnapshotKindFilesystem,
			StorageRef:       baseTreeOID,
			TreeOID:          baseTreeOID,
			ObjectFormat:     shadowFormat,
			GitInternalsHash: baseInternals.Digest,
			CreatedAt:        now,
		},
		gitInternals: baseInternals,
		symlinks:     baseSymlinks,
		files:        baseFiles,
		allTreePaths: baseTreePaths,
	}
	st.mu.Unlock()

	return st.Diff(ctx, DiffReq{
		WorkspaceID:    wsID,
		BaseSnapshotID: baseSnapID,
		Policy:         canonPol,
		Fence:          ephemeralFence,
	})
}

func (s *GitWorktreeStore) getWorkspace(id string) (*workspaceRecord, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: empty workspace_id", ErrWorkspaceNotFound)
	}
	s.mu.RLock()
	ws, ok := s.workspaces[id]
	s.mu.RUnlock()
	if !ok && s.persistsSnapshots() {
		if err := s.ensureLoaded(id); err != nil {
			return nil, err
		}
		s.mu.RLock()
		ws, ok = s.workspaces[id]
		s.mu.RUnlock()
	}
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrWorkspaceNotFound, id)
	}
	return ws, nil
}

func (s *GitWorktreeStore) getSnapshot(wsID, snapID string) (*snapshotRecord, error) {
	snapID = strings.TrimSpace(snapID)
	if snapID == "" {
		return nil, fmt.Errorf("%w: empty snapshot_id", ErrSnapshotNotFound)
	}
	s.mu.RLock()
	snap, ok := s.snapshots[snapID]
	s.mu.RUnlock()
	if !ok || snap.meta.WorkspaceID != wsID {
		return nil, fmt.Errorf("%w: %q", ErrSnapshotNotFound, snapID)
	}
	return snap, nil
}

func (s *GitWorktreeStore) validateFence(ctx context.Context, ws *workspaceRecord, fence LeaseFence, enforceRequired bool) error {
	if fence.FenceToken < 0 {
		return fmt.Errorf("%w: negative fence_token %d", ErrStaleFence, fence.FenceToken)
	}
	if s.cfg.FenceValidator != nil {
		if err := s.cfg.FenceValidator.ValidateFence(ctx, fence); err != nil {
			if errors.Is(err, ErrStaleFence) {
				return err
			}
			return fmt.Errorf("%w: %v", ErrStaleFence, err)
		}
	} else if enforceRequired && !s.allowUnfenced {
		return fmt.Errorf("%w: fence validator is required (D4.4 fail-closed default)", ErrStaleFence)
	}

	if ws != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		sessKey := strings.TrimSpace(fence.SessionKey)
		if s.cfg.FenceValidator != nil || ws.boundSessionKey != "" || sessKey != "" {
			if ws.boundSessionKey == "" {
				if sessKey != "" {
					ws.boundSessionKey = sessKey
				}
			} else if sessKey != ws.boundSessionKey {
				return fmt.Errorf("%w: fence session_key %q does not match workspace bound session_key %q",
					ErrStaleFence, sessKey, ws.boundSessionKey)
			}
		}
		if ws.highestFenceToken > 0 && fence.FenceToken < ws.highestFenceToken {
			return fmt.Errorf("%w: token %d < highest seen %d for workspace %q",
				ErrStaleFence, fence.FenceToken, ws.highestFenceToken, ws.id)
		}
		if fence.FenceToken > ws.highestFenceToken {
			ws.highestFenceToken = fence.FenceToken
		}
	}
	return nil
}

func (s *GitWorktreeStore) captureSnapshot(ctx context.Context, ws *workspaceRecord, kind string, fenceToken int64) (*snapshotRecord, error) {
	if ws.privateGitDir == "" {
		return nil, fmt.Errorf("workspace %q missing Zone 1 private object store", ws.id)
	}
	captured, err := captureWorkingTreeWithLedger(ctx, ws.worktreePath, ws.privateGitDir, ws.objectFormat, ws.ignoreInternalDirs, s.mut.DisableNoReplaceObjects, s.getPlaceholderLedger())
	if err != nil {
		return nil, fmt.Errorf("capture working tree: %w", err)
	}
	treeOID := captured.treeOID

	var gitInternals *gitInternalsInventory
	var gitDigest string
	if ws.isShadowGitDir {
		gitInternals, err = captureGitInternals(ws.worktreePath, "", "")
	} else {
		gitInternals, err = captureGitInternals(ws.worktreePath, ws.gitDir, ws.gitCommonDir)
	}
	if err != nil {
		return nil, fmt.Errorf("capture .git internals: %w", err)
	}
	gitDigest = gitInternals.Digest

	var headOID string
	if !ws.isShadowGitDir {
		if out, cerr := s.runGit(ctx, ws.worktreePath, nil, nil, "rev-parse", "--verify", "HEAD"); cerr == nil {
			headOID = strings.TrimSpace(string(out))
		}
		snapshotSourceInfoExclude(ws.gitCommonDir, ws.gitDir, ws.privateGitDir)
	}

	now := s.now()
	snapID := "snap_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]

	if s.persistsSnapshots() {
		if perr := s.pinSnapshotCommit(ctx, ws, snapID, treeOID, now); perr != nil {
			return nil, fmt.Errorf("pin snapshot commit %q: %w", snapID, perr)
		}
	}

	s.mu.Lock()
	if cur, exists := s.workspaces[ws.id]; !exists || cur != ws {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %q", ErrWorkspaceNotFound, ws.id)
	}
	parentID := ws.latestSnapshotID
	rec := &snapshotRecord{
		meta: Snapshot{
			SchemaVersion:    SchemaVersionC3,
			SnapshotID:       snapID,
			ParentSnapshotID: parentID,
			WorkspaceID:      ws.id,
			Kind:             kind,
			StorageRef:       treeOID,
			TreeOID:          treeOID,
			CommitOID:        headOID,
			ObjectFormat:     ws.objectFormat,
			GitInternalsHash: gitDigest,
			FenceToken:       fenceToken,
			CreatedAt:        now,
		},
		gitInternals:            gitInternals,
		symlinks:                captured.symlinks,
		files:                   captured.files,
		allTreePaths:            captured.allTreePaths,
		forbiddenGitPaths:       captured.forbiddenGitPaths,
		forbiddenBackslashPaths: captured.forbiddenBackslashPaths,
	}
	s.snapshots[snapID] = rec
	ws.latestSnapshotID = snapID
	s.mu.Unlock()

	if s.persistsSnapshots() {
		if merr := s.saveWorkspaceManifest(ws.id); merr != nil {
			s.mu.Lock()
			delete(s.snapshots, snapID)
			ws.latestSnapshotID = parentID
			s.mu.Unlock()
			return nil, fmt.Errorf("persist workspace manifest for snapshot %q: %w", snapID, merr)
		}
	}

	return rec, nil
}

// snapshotSourceInfoExclude copies the source repository's .git/info/exclude into
// the Zone 1 private object store (<privateGitDir>/info/yoke-source-exclude) so
// historical --at-turn exports can still evaluate repository-local exclude rules
// even if the live worktree or its .git directory is later removed.
// If .git/info/exclude is a symlink, non-regular file, or unreadable, this skips
// writing the snapshot rather than writing an empty file so a later gone-WorkDir
// export fails closed.
func snapshotSourceInfoExclude(gitCommonDir, gitDir, privateGitDir string) {
	if strings.TrimSpace(privateGitDir) == "" {
		return
	}
	baseGitDir := strings.TrimSpace(gitCommonDir)
	if baseGitDir == "" {
		baseGitDir = strings.TrimSpace(gitDir)
	}
	if baseGitDir == "" {
		return
	}
	var data []byte
	src := filepath.Join(baseGitDir, "info", "exclude")
	fi, err := os.Lstat(src)
	switch {
	case os.IsNotExist(err):
		// Source repository genuinely has no .git/info/exclude file.
		data = nil
	case err != nil:
		return
	case !fi.Mode().IsRegular():
		return
	default:
		b, rerr := os.ReadFile(src)
		if rerr != nil {
			return
		}
		data = b
	}
	if st, serr := os.Stat(privateGitDir); serr != nil || !st.IsDir() {
		return
	}
	dstInfo := filepath.Join(privateGitDir, "info")
	if err := os.MkdirAll(dstInfo, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dstInfo, "yoke-source-exclude"), data, 0o600)
}

func (s *GitWorktreeStore) checkSymlinkEntry(
	ctx context.Context,
	ws *workspaceRecord,
	candSnap *snapshotRecord,
	linkPath string,
	blobOID string,
	policy PathPolicy,
	addViol func(Violation),
) error {
	target, ok := candSnap.symlinks[linkPath]
	if !ok {
		raw, err := s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "cat-file", "blob", blobOID)
		if err != nil {
			return fmt.Errorf("read symlink blob %s for %q: %w", blobOID, linkPath, err)
		}
		target = string(raw)
	}
	pol, action, resolved, blocked := policy.classifySymlinkTargetWithTree(
		linkPath, target, ws.worktreePath, ws.canonicalWorktreePath, candSnap.symlinks,
		candSnap.files, candSnap.allTreePaths,
	)
	if blocked {
		addViol(Violation{
			Path:   linkPath,
			Policy: pol,
			Action: action,
			Target: resolved,
			Detail: fmt.Sprintf("symlink %q -> %q resolves to %q", linkPath, target, resolved),
		})
	}
	return nil
}

func (s *GitWorktreeStore) emitPromoteRejected(reqSink adapter.EventSink, rep DiffReport, meta EventMeta) {
	sink := reqSink
	if sink == nil {
		sink = s.cfg.EventSink
	}
	if sink == nil {
		return
	}
	sink.EmitEvent(NewPromoteRejectedEvent(rep, meta, s.now()))
}

// --- Git plumbing helpers ---

func runGit(ctx context.Context, dir string, extraEnv []string, stdin []byte, args ...string) ([]byte, error) {
	return runGitWithOpts(ctx, dir, extraEnv, stdin, false, args...)
}

func trimIncompleteUTF8Suffix(b []byte) []byte {
	// Trim at most 3 trailing continuation/lead bytes if a multi-byte rune was cut mid-sequence.
	for trim := 0; trim < 4 && len(b) > 0; trim++ {
		if b[len(b)-1] < 0x80 {
			return b
		}
		// Check if trailing 1..4 bytes form a valid UTF-8 sequence.
		start := len(b) - 4
		if start < 0 {
			start = 0
		}
		tail := b[start:]
		valid := true
		for i := 0; i < len(tail); {
			c := tail[i]
			var size int
			switch {
			case c < 0x80:
				size = 1
			case c&0xE0 == 0xC0:
				size = 2
			case c&0xF0 == 0xE0:
				size = 3
			case c&0xF8 == 0xF0:
				size = 4
			default:
				i++
				continue
			}
			if i+size > len(tail) {
				valid = false
				break
			}
			i += size
		}
		if valid {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}

func (s *GitWorktreeStore) runGitBoundedOutput(ctx context.Context, dir string, extraEnv []string, maxBytes int, args ...string) ([]byte, bool, error) {
	return runGitBoundedWithOpts(ctx, dir, extraEnv, s.mut.DisableNoReplaceObjects, maxBytes, args...)
}

func runGitBoundedWithOpts(ctx context.Context, dir string, extraEnv []string, disableNoReplace bool, maxBytes int, args ...string) ([]byte, bool, error) {
	baseArgs := []string{
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fileMode=true",
		"-c", "core.symlinks=true",
		"-c", "core.autocrlf=false",
		"-c", "core.quotePath=false",
		"-c", "core.pager=cat",
		"-c", "core.sshCommand=false",
		"-c", "core.alternateRefsCommand=false",
		"-c", "core.gitProxy=false",
		"-c", "credential.helper=",
		"-c", "submodule.recurse=false",
		"-c", "diff.external=",
		"-c", "protocol.ext.allow=never",
		"-c", "advice.graftFileDeprecated=false",
	}
	fullArgs := append(baseArgs, args...)
	cmdCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, "git", fullArgs...)
	if dir != "" {
		cmd.Dir = dir
	}

	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_GRAFT_FILE=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1",
		"LANG=C",
		"LC_ALL=C",
	}
	if !disableNoReplace {
		env = append(env, "GIT_NO_REPLACE_OBJECTS=1")
	}
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		env = append(env, "TMPDIR="+tmp)
	}
	env = append(env, extraEnv...)
	// Re-pin locale after extraEnv so callers cannot accidentally break English git error matching.
	env = append(env, "LANG=C", "LC_ALL=C", "LANGUAGE=C")
	cmd.Env = env

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, fmt.Errorf("git %s stdout pipe: %w", strings.Join(args, " "), err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, false, fmt.Errorf("git %s start: %w", strings.Join(args, " "), err)
	}

	if maxBytes < 0 {
		maxBytes = 0
	}
	var buf []byte
	truncated := false
	readLimit := int64(maxBytes) + 1
	raw, readErr := io.ReadAll(io.LimitReader(stdoutPipe, readLimit))
	if int64(len(raw)) > int64(maxBytes) {
		truncated = true
		buf = raw[:maxBytes]
		// Kill git immediately once the output cap is reached instead of draining stdout.
		_ = stdoutPipe.Close()
		cancel()
	} else {
		buf = raw
	}

	waitErr := cmd.Wait()
	if truncated && ctx.Err() == nil {
		return buf, true, nil
	}
	if readErr != nil {
		return buf, truncated, fmt.Errorf("git %s read stdout: %w", strings.Join(args, " "), readErr)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return buf, truncated, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), waitErr, msg)
		}
		return buf, truncated, fmt.Errorf("git %s: %w", strings.Join(args, " "), waitErr)
	}
	return buf, truncated, nil
}

func newSanitizedGitCmd(ctx context.Context, dir string, extraEnv []string, disableNoReplace bool, args ...string) *exec.Cmd {
	baseArgs := []string{
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fileMode=true",
		"-c", "core.symlinks=true",
		"-c", "core.autocrlf=false",
		"-c", "core.quotePath=false",
		"-c", "core.pager=cat",
		"-c", "core.sshCommand=false",
		"-c", "core.alternateRefsCommand=false",
		"-c", "core.gitProxy=false",
		"-c", "credential.helper=",
		"-c", "submodule.recurse=false",
		"-c", "diff.external=",
		"-c", "protocol.ext.allow=never",
		"-c", "advice.graftFileDeprecated=false",
	}
	fullArgs := append(baseArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	if dir != "" {
		cmd.Dir = dir
	}

	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_GRAFT_FILE=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1",
		"LANG=C",
		"LC_ALL=C",
	}
	if !disableNoReplace {
		env = append(env, "GIT_NO_REPLACE_OBJECTS=1")
	}
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		env = append(env, "TMPDIR="+tmp)
	}
	env = append(env, extraEnv...)
	// Re-pin locale after extraEnv so callers cannot accidentally break English git error matching.
	env = append(env, "LANG=C", "LC_ALL=C", "LANGUAGE=C")
	cmd.Env = env
	return cmd
}

func runGitWithOpts(ctx context.Context, dir string, extraEnv []string, stdin []byte, disableNoReplace bool, args ...string) ([]byte, error) {
	cmd := newSanitizedGitCmd(ctx, dir, extraEnv, disableNoReplace, args...)

	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return stdout.Bytes(), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return stdout.Bytes(), fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

func verifyTreeObject(ctx context.Context, gitDir, treeOID string, disableNoReplace bool) error {
	if strings.TrimSpace(treeOID) == "" {
		return fmt.Errorf("empty tree OID")
	}
	out, err := runGitWithOpts(ctx, "", []string{"GIT_DIR=" + gitDir}, nil, disableNoReplace, "cat-file", "-t", treeOID)
	if err != nil {
		return err
	}
	if got := strings.TrimSpace(string(out)); got != "tree" {
		return fmt.Errorf("object %s has type %q, want tree", treeOID, got)
	}
	return nil
}

func createCommitFromTree(ctx context.Context, gitDir, treeOID, parentCommitOID string, req ExportGitReq, now time.Time, disableNoReplace bool) (string, error) {
	authorName := strings.TrimSpace(req.AuthorName)
	if authorName == "" {
		authorName = "yoke-workspace"
	}
	authorEmail := strings.TrimSpace(req.AuthorEmail)
	if authorEmail == "" {
		authorEmail = "workspace@yoke.local"
	}
	msg := strings.TrimSpace(req.CommitMessage)
	if msg == "" {
		msg = "workspace export"
	}

	ts := now.UTC().Format(time.RFC3339)
	extraEnv := []string{
		"GIT_DIR=" + gitDir,
		"GIT_AUTHOR_NAME=" + authorName,
		"GIT_AUTHOR_EMAIL=" + authorEmail,
		"GIT_AUTHOR_DATE=" + ts,
		"GIT_COMMITTER_NAME=" + authorName,
		"GIT_COMMITTER_EMAIL=" + authorEmail,
		"GIT_COMMITTER_DATE=" + ts,
	}
	args := []string{"commit-tree", treeOID}
	if strings.TrimSpace(parentCommitOID) != "" {
		args = append(args, "-p", strings.TrimSpace(parentCommitOID))
	}
	args = append(args, "-m", msg)
	out, err := runGitWithOpts(ctx, "", extraEnv, nil, disableNoReplace, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

type indexItem struct {
	mode string
	oid  string
	rel  string
}

type capturedTree struct {
	treeOID                 string
	symlinks                map[string]string
	files                   map[string]bool
	allTreePaths            []string
	forbiddenGitPaths       map[string]string
	forbiddenBackslashPaths map[string]string
}

// writeLooseGitBlob writes a loose git blob object atomically into
// `<gitDir>/objects/<oid[:2]>/<oid[2:]>` directly in Go using the workspace's
// recorded object format ("sha1" or "sha256") without spawning external processes
// or opening live workspace paths.
func writeLooseGitBlob(gitDir, objectFormat string, data []byte) (string, error) {
	h, err := newGitObjectHasher(objectFormat)
	if err != nil {
		return "", err
	}
	header := fmt.Sprintf("blob %d\x00", len(data))
	_, _ = io.WriteString(h, header)
	_, _ = h.Write(data)
	oid := hex.EncodeToString(h.Sum(nil))

	objDir := filepath.Join(gitDir, "objects", oid[:2])
	objPath := filepath.Join(objDir, oid[2:])
	if _, err := os.Stat(objPath); err == nil {
		return oid, nil
	}
	if err := os.MkdirAll(objDir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir loose object dir: %w", err)
	}
	tmp, err := os.CreateTemp(objDir, "tmp_obj_*")
	if err != nil {
		return "", fmt.Errorf("create temp loose object: %w", err)
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	zw := zlib.NewWriter(tmp)
	if _, err := io.WriteString(zw, header); err != nil {
		_ = zw.Close()
		cleanupTmp()
		return "", fmt.Errorf("compress blob header: %w", err)
	}
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		cleanupTmp()
		return "", fmt.Errorf("compress blob payload: %w", err)
	}
	if err := zw.Close(); err != nil {
		cleanupTmp()
		return "", fmt.Errorf("finalize compressed blob: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanupTmp()
		return "", fmt.Errorf("chmod temp loose object: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("close temp loose object: %w", err)
	}
	if err := os.Rename(tmpName, objPath); err != nil {
		_ = os.Remove(tmpName)
		// Another concurrent writer may have committed the exact same content-addressed blob.
		if _, serr := os.Stat(objPath); serr == nil {
			return oid, nil
		}
		return "", fmt.Errorf("install loose object %s: %w", oid, err)
	}
	return oid, nil
}

// captureWorkingTree traverses worktreePath strictly through per-directory os.Root handles
// and open file descriptors (verifying os.SameFile on every directory and regular file fd),
// hashes file contents directly from the verified open fds into Zone 1's private loose object
// store (zero TOCTOU symlink following, zero host file exfiltration), and writes the immutable
// git tree object.
func captureWorkingTree(ctx context.Context, worktreePath, targetGitDir, objectFormat string, ignoreDirs []string, disableNoReplace bool) (capturedTree, error) {
	return captureWorkingTreeWithLedger(ctx, worktreePath, targetGitDir, objectFormat, ignoreDirs, disableNoReplace, nil)
}

func captureWorkingTreeWithLedger(ctx context.Context, worktreePath, targetGitDir, objectFormat string, ignoreDirs []string, disableNoReplace bool, ledger *PlaceholderLedger) (capturedTree, error) {
	fmtName, err := validateObjectFormat(objectFormat)
	if err != nil {
		return capturedTree{}, err
	}
	out := capturedTree{
		symlinks:                make(map[string]string),
		files:                   make(map[string]bool),
		forbiddenGitPaths:       make(map[string]string),
		forbiddenBackslashPaths: make(map[string]string),
	}
	var items []indexItem

	wsRoot, err := os.OpenRoot(worktreePath)
	if err != nil {
		return capturedTree{}, fmt.Errorf("open workspace root %q: %w", worktreePath, err)
	}
	defer func() { _ = wsRoot.Close() }()

	rootDirFile, err := wsRoot.Open(".")
	if err != nil {
		return capturedTree{}, fmt.Errorf("open workspace root dir: %w", err)
	}

	var walkDir func(dirRoot *os.Root, dirFile *os.File, dirRel string) (int, error)
	walkDir = func(dirRoot *os.Root, dirFile *os.File, dirRel string) (int, error) {
		entries, rerr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if rerr != nil {
			return 0, fmt.Errorf("readdir %q: %w", dirRel, rerr)
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		count := 0
		for _, de := range entries {
			if err := ctx.Err(); err != nil {
				return count, err
			}
			name := de.Name()
			rel := name
			if dirRel != "" {
				rel = dirRel + "/" + name
			}

			// Root `.git` entry (dir, file, or symlink) is handled separately by captureGitInternals.
			if rel == ".git" {
				continue
			}

			// Ignore strictly unchanged bwrap extension-mask placeholders created by yoke.
			if ledger != nil && ledger.IsUnchangedPlaceholder(filepath.Join(worktreePath, filepath.FromSlash(rel))) {
				continue
			}

			linfo, lerr := dirRoot.Lstat(name)
			if lerr != nil {
				return count, fmt.Errorf("lstat %q: %w", rel, lerr)
			}
			mode := linfo.Mode()

			hasBackslash := strings.ContainsRune(rel, '\\')
			isGitVar := IsGitInternalPath(rel)

			if mode.IsDir() {
				if !hasBackslash && !isGitVar && shouldIgnoreInternalDir(rel, ignoreDirs) {
					continue
				}
				subRoot, serr := dirRoot.OpenRoot(name)
				if serr != nil {
					return count, fmt.Errorf("open subdir %q: %w", rel, serr)
				}
				subFile, ferr := subRoot.Open(".")
				if ferr != nil {
					_ = subRoot.Close()
					return count, fmt.Errorf("open subdir handle %q: %w", rel, ferr)
				}
				sinfo, sterr := subFile.Stat()
				if sterr != nil || !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
					_ = subFile.Close()
					_ = subRoot.Close()
					return count, fmt.Errorf("TOCTOU directory swap detected on %q", rel)
				}
				childCount, werr := walkDir(subRoot, subFile, rel)
				_ = subRoot.Close()
				if werr != nil {
					return count, werr
				}
				if childCount == 0 && (hasBackslash || isGitVar) {
					if hasBackslash {
						out.forbiddenBackslashPaths[rel] = "add"
					}
					if isGitVar {
						out.forbiddenGitPaths[rel] = "add"
					}
				}
				count += childCount
				continue
			}

			count++
			isSym := mode&os.ModeSymlink != 0
			isReg := mode.IsRegular()
			if !isSym && !isReg {
				return count, fmt.Errorf("%w: unsupported special file %q (mode=%v)", ErrUnsafeRestore, rel, mode)
			}

			// Record backslash-bearing paths and `.git` variants directly without passing
			// them to git update-index (which silently drops NTFS/HFS `.git` variants).
			if hasBackslash || isGitVar {
				action := "add"
				if isSym {
					action = "symlink"
				}
				if hasBackslash {
					out.forbiddenBackslashPaths[rel] = action
				}
				if isGitVar {
					out.forbiddenGitPaths[rel] = action
				}
				continue
			}

			if isSym {
				target, rerr := dirRoot.Readlink(name)
				if rerr != nil {
					return count, fmt.Errorf("readlink %q: %w", rel, rerr)
				}
				oid, berr := writeLooseGitBlob(targetGitDir, fmtName, []byte(target))
				if berr != nil {
					return count, fmt.Errorf("hash symlink %q: %w", rel, berr)
				}
				out.symlinks[rel] = target
				out.allTreePaths = append(out.allTreePaths, rel)
				items = append(items, indexItem{mode: "120000", oid: oid, rel: rel})
				continue
			}

			// Regular file: open strictly relative to dirRoot's open directory fd,
			// verify fstat matches lstat via os.SameFile (blocks both host-escaping and
			// in-directory TOCTOU symlink swaps), and read bytes strictly from the open fd.
			f, oerr := dirRoot.Open(name)
			if oerr != nil {
				return count, fmt.Errorf("open regular file %q: %w", rel, oerr)
			}
			finfo, ferr := f.Stat()
			if ferr != nil {
				_ = f.Close()
				return count, fmt.Errorf("fstat %q: %w", rel, ferr)
			}
			if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
				_ = f.Close()
				return count, fmt.Errorf("TOCTOU file swap detected on %q", rel)
			}
			data, rerr := io.ReadAll(f)
			_ = f.Close()
			if rerr != nil {
				return count, fmt.Errorf("read regular file %q: %w", rel, rerr)
			}

			gitMode := "100644"
			if finfo.Mode().Perm()&0o111 != 0 {
				gitMode = "100755"
			}
			oid, berr := writeLooseGitBlob(targetGitDir, fmtName, data)
			if berr != nil {
				return count, fmt.Errorf("hash regular file %q: %w", rel, berr)
			}
			out.files[rel] = true
			out.allTreePaths = append(out.allTreePaths, rel)
			items = append(items, indexItem{mode: gitMode, oid: oid, rel: rel})
		}
		return count, nil
	}

	if _, err := walkDir(wsRoot, rootDirFile, ""); err != nil {
		return capturedTree{}, err
	}

	treeOID, err := writeIndexItemsToTree(ctx, targetGitDir, items, disableNoReplace)
	if err != nil {
		return capturedTree{}, err
	}
	out.treeOID = treeOID
	return out, nil
}

func writeEntriesToGitTree(ctx context.Context, gitDir, objectFormat string, entries map[string]DirSnapshotEntry) (string, map[string]string, map[string]bool, []string, error) {
	fmtName, ferr := validateObjectFormat(objectFormat)
	if ferr != nil {
		return "", nil, nil, nil, ferr
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	items := make([]indexItem, 0, len(keys))
	symlinks := make(map[string]string)
	files := make(map[string]bool)
	allTreePaths := make([]string, 0, len(keys))
	seen := make(map[string]bool, len(keys))

	for _, rel := range keys {
		ent := entries[rel]
		normRel, err := NormalizeRelPath(rel)
		if err != nil {
			return "", nil, nil, nil, fmt.Errorf("invalid base entry path %q: %w", rel, err)
		}
		if seen[normRel] {
			continue
		}
		seen[normRel] = true
		if ent.IsSymlink {
			oid, herr := writeLooseGitBlob(gitDir, fmtName, []byte(ent.SymlinkTarget))
			if herr != nil {
				return "", nil, nil, nil, fmt.Errorf("hash base symlink %q: %w", normRel, herr)
			}
			items = append(items, indexItem{mode: "120000", oid: oid, rel: normRel})
			symlinks[normRel] = ent.SymlinkTarget
			allTreePaths = append(allTreePaths, normRel)
			continue
		}
		oid, herr := writeLooseGitBlob(gitDir, fmtName, ent.Data)
		if herr != nil {
			return "", nil, nil, nil, fmt.Errorf("hash base file %q: %w", normRel, herr)
		}
		perm := ent.Mode.Perm()
		if perm == 0 {
			perm = 0o644
		}
		gitMode := "100644"
		if perm&0o111 != 0 {
			gitMode = "100755"
		}
		items = append(items, indexItem{mode: gitMode, oid: oid, rel: normRel})
		files[normRel] = true
		allTreePaths = append(allTreePaths, normRel)
	}

	treeOID, err := writeIndexItemsToTree(ctx, gitDir, items, false)
	if err != nil {
		return "", nil, nil, nil, err
	}
	return treeOID, symlinks, files, allTreePaths, nil
}

func writeIndexItemsToTree(ctx context.Context, gitDir string, items []indexItem, disableNoReplace bool) (string, error) {
	idxDir, err := os.MkdirTemp("", "yoke-ws-idx-*")
	if err != nil {
		return "", fmt.Errorf("create temp index dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(idxDir) }()

	idxFile := filepath.Join(idxDir, "index")
	env := []string{
		"GIT_DIR=" + gitDir,
		"GIT_INDEX_FILE=" + idxFile,
	}

	if len(items) == 0 {
		if _, err := runGitWithOpts(ctx, "", env, nil, disableNoReplace, "read-tree", "--empty"); err != nil {
			return "", fmt.Errorf("read-tree --empty: %w", err)
		}
	} else {
		var buf bytes.Buffer
		for _, it := range items {
			buf.WriteString(it.mode)
			buf.WriteByte(' ')
			buf.WriteString(it.oid)
			buf.WriteByte('\t')
			buf.WriteString(it.rel)
			buf.WriteByte(0)
		}
		if _, err := runGitWithOpts(ctx, "", env, buf.Bytes(), disableNoReplace, "update-index", "-z", "--index-info"); err != nil {
			return "", fmt.Errorf("update-index: %w", err)
		}
		// Fail closed if git's verify_path() silently dropped any entry from the index.
		lsOut, lerr := runGitWithOpts(ctx, "", env, nil, disableNoReplace, "ls-files", "-z")
		if lerr != nil {
			return "", fmt.Errorf("verify indexed entry count via ls-files: %w", lerr)
		}
		indexedCount := 0
		for _, tok := range bytes.Split(lsOut, []byte{0}) {
			if len(tok) > 0 {
				indexedCount++
			}
		}
		if indexedCount != len(items) {
			return "", fmt.Errorf("update-index silently dropped %d of %d paths", len(items)-indexedCount, len(items))
		}
	}

	out, err := runGitWithOpts(ctx, "", env, nil, disableNoReplace, "write-tree")
	if err != nil {
		return "", fmt.Errorf("write-tree: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// --- Restore hardening validation & filter-free materialization ---

type treeCheckoutEntry struct {
	mode string
	kind string
	oid  string
	path string
}

func validateGitTreeBeforeCheckout(ctx context.Context, repoPath, ref string, disableNoReplace bool) ([]treeCheckoutEntry, error) {
	if _, err := runGitWithOpts(ctx, repoPath, nil, nil, disableNoReplace, "rev-parse", "--verify", ref+"^{tree}"); err != nil {
		if isGitDefiniteError(err, "needed a single revision", "not a valid object name", "unknown revision", "ambiguous argument", "bad revision", "not a valid ref", "missing object", "bad object") {
			return nil, fmt.Errorf("%w: ref %q in %q: %v", ErrInvalidRef, ref, repoPath, err)
		}
		return nil, fmt.Errorf("resolve ref %q in %q: %w", ref, repoPath, err)
	}
	out, err := runGitWithOpts(ctx, repoPath, nil, nil, disableNoReplace, "ls-tree", "-r", "-z", ref)
	if err != nil {
		return nil, fmt.Errorf("inspect tree at ref %q: %w", ref, err)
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
			return nil, fmt.Errorf("%w: unsafe path %q in ref %q: %v", ErrUnsafeRestore, entryPath, ref, nerr)
		}
		if IsGitInternalPath(normPath) {
			return nil, fmt.Errorf("%w: ref %q contains forbidden .git path %q", ErrUnsafeRestore, ref, normPath)
		}
		switch mode {
		case "100644", "100755", "120000", "160000":
		default:
			return nil, fmt.Errorf("%w: unsupported git entry mode %q at %q in ref %q", ErrUnsafeRestore, mode, normPath, ref)
		}
		entries = append(entries, treeCheckoutEntry{
			mode: mode,
			kind: kind,
			oid:  oid,
			path: normPath,
		})
		if mode == "120000" {
			tgtBytes, cerr := runGitWithOpts(ctx, repoPath, nil, nil, disableNoReplace, "cat-file", "blob", oid)
			if cerr != nil {
				return nil, fmt.Errorf("%w: read symlink %q in ref %q: %v", ErrUnsafeRestore, normPath, ref, cerr)
			}
			tgt := string(tgtBytes)
			symlinks[normPath] = tgt
			symList = append(symList, symCheck{path: normPath, target: tgt})
		}
	}

	emptyPolicy := PathPolicy{}
	for _, sc := range symList {
		if _, action, resolved, blocked := emptyPolicy.ClassifySymlinkTarget(sc.path, sc.target, "", "", symlinks); blocked {
			return nil, fmt.Errorf("%w: symlink %q -> %q in ref %q (%s -> %q)", ErrUnsafeRestore, sc.path, sc.target, ref, action, resolved)
		}
	}
	return entries, nil
}

// materializeValidatedTree writes validated git tree entries directly into worktreePath
// through os.OpenRoot using `git cat-file --batch`, bypassing `git checkout` completely so
// repository-controlled filter.*.smudge / filter.*.process commands can never execute.
func materializeValidatedTree(ctx context.Context, repoPath, worktreePath string, entries []treeCheckoutEntry, disableNoReplace bool) error {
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
	batchOut, err := runGitWithOpts(ctx, repoPath, nil, stdinBuf.Bytes(), disableNoReplace, "cat-file", "--batch")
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

func validateWorktreeOnDisk(worktreePath, canonWorktree string, ignoreDirs []string) error {
	symlinks := make(map[string]string)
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
		if rel == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if shouldIgnoreInternalDir(rel, ignoreDirs) {
				return filepath.SkipDir
			}
			return nil
		}
		if _, nerr := NormalizeRelPath(rel); nerr != nil {
			return fmt.Errorf("%w: invalid workspace path %q: %v", ErrUnsafeRestore, rel, nerr)
		}
		if IsGitInternalPath(rel) {
			return fmt.Errorf("%w: forbidden .git path variant %q", ErrUnsafeRestore, rel)
		}
		typ := d.Type()
		if typ&os.ModeSymlink != 0 {
			tgt, lerr := os.Readlink(full)
			if lerr != nil {
				return fmt.Errorf("readlink %q: %w", rel, lerr)
			}
			symlinks[rel] = tgt
			return nil
		}
		if !typ.IsRegular() {
			return fmt.Errorf("%w: special file/device node %q (mode=%v) not allowed", ErrUnsafeRestore, rel, typ)
		}
		return nil
	})
	if err != nil {
		return err
	}

	emptyPolicy := PathPolicy{}
	for linkPath, tgt := range symlinks {
		if _, action, resolved, blocked := emptyPolicy.ClassifySymlinkTarget(linkPath, tgt, worktreePath, canonWorktree, symlinks); blocked {
			return fmt.Errorf("%w: symlink %q -> %q (%s -> %q)", ErrUnsafeRestore, linkPath, tgt, action, resolved)
		}
	}
	return nil
}

// --- diff-tree -r -M -z parser ---

type rawDiffEntry struct {
	oldMode string
	newMode string
	oldOID  string
	newOID  string
	status  string
	path1   string
	path2   string
}

func parseDiffTreeRawZ(out []byte) ([]rawDiffEntry, error) {
	if len(out) == 0 {
		return nil, nil
	}
	tokens := bytes.Split(out, []byte{0})
	var entries []rawDiffEntry

	for i := 0; i < len(tokens); {
		tok := tokens[i]
		if len(tok) == 0 {
			i++
			continue
		}
		// Header starts with ':' (skip commit hash line if git ever prefixes one).
		if tok[0] != ':' {
			i++
			continue
		}
		fields := strings.Fields(string(tok[1:]))
		if len(fields) != 5 {
			return nil, fmt.Errorf("malformed diff-tree header %q", string(tok))
		}
		e := rawDiffEntry{
			oldMode: fields[0],
			newMode: fields[1],
			oldOID:  fields[2],
			newOID:  fields[3],
			status:  fields[4],
		}
		i++
		if i >= len(tokens) {
			return nil, fmt.Errorf("truncated diff-tree path after %q", string(tok))
		}
		e.path1 = string(tokens[i])
		i++
		if strings.HasPrefix(e.status, "R") || strings.HasPrefix(e.status, "C") {
			if i >= len(tokens) {
				return nil, fmt.Errorf("truncated diff-tree rename target for %q", e.path1)
			}
			e.path2 = string(tokens[i])
			i++
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func diffStatusToAction(status, newMode string) string {
	switch {
	case status == "A":
		if newMode == "120000" {
			return "symlink"
		}
		return "add"
	case status == "D":
		return "delete"
	case status == "T":
		if newMode == "120000" {
			return "symlink"
		}
		return "type_change"
	case status == "M":
		if newMode == "120000" {
			return "symlink"
		}
		return "modify"
	default:
		return strings.ToLower(status)
	}
}

func normalizeIgnoreDirs(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		p := strings.TrimSpace(r)
		if p == "" {
			continue
		}
		p = strings.ReplaceAll(p, "\\", "/")
		p = path.Clean(p)
		p = strings.TrimPrefix(p, "./")
		p = strings.TrimSuffix(p, "/")
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") {
			continue
		}
		// Never allow ignoring `.git` or any `.git` subpath.
		if IsGitInternalPath(p) {
			continue
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func shouldIgnoreInternalDir(rel string, ignoreDirs []string) bool {
	if isReservedRewindTempPath(rel) {
		return true
	}
	for _, d := range ignoreDirs {
		if name, ok := strings.CutPrefix(d, anyDepthPrefix); ok {
			if rel == name || strings.HasPrefix(rel, name+"/") ||
				strings.HasSuffix(rel, "/"+name) || strings.Contains(rel, "/"+name+"/") {
				return true
			}
			continue
		}
		if rel == d || strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

// anyDepthPrefix marks a snapshot-ignore entry that matches a directory name at any depth.
const anyDepthPrefix = "**/"

// encodeSnapshotIgnore converts user-facing snapshot ignore entries into internal ignore
// entries: a bare name becomes an any-depth entry, a path containing "/" stays root-anchored.
// Entries that are unsafe (absolute, traversal, wildcard, .git) are dropped.
func encodeSnapshotIgnore(raw []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range raw {
		p := strings.TrimSpace(strings.ReplaceAll(r, "\\", "/"))
		if p == "" || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "*?[") {
			continue
		}
		p = path.Clean(p)
		p = strings.TrimSuffix(strings.TrimPrefix(p, "./"), "/")
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || IsGitInternalPath(p) {
			continue
		}
		if !strings.Contains(p, "/") {
			p = anyDepthPrefix + p
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// driverIgnoreDirs returns the ignore entries understood by remote sandbox drivers
// (root-anchored paths). Any-depth entries are sent in their root form; nested matches are
// filtered host-side after download.
func driverIgnoreDirs(dirs []string) []string {
	if len(dirs) == 0 {
		return nil
	}
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if name, ok := strings.CutPrefix(d, anyDepthPrefix); ok {
			out = append(out, name)
			continue
		}
		out = append(out, d)
	}
	return out
}

// mergeSnapshotIgnore appends encoded snapshot-ignore entries to base, dropping (with a
// warning) every entry that matches a path tracked in the worktree HEAD.
func mergeSnapshotIgnore(ctx context.Context, worktree string, base, snapshotIgnore []string) ([]string, []string) {
	enc := encodeSnapshotIgnore(snapshotIgnore)
	if len(enc) == 0 {
		return base, nil
	}
	var tracked []string
	if out, err := runGit(ctx, worktree, nil, nil, "ls-tree", "-r", "--name-only", "-z", "HEAD"); err == nil {
		for _, t := range strings.Split(string(out), "\x00") {
			if t != "" {
				tracked = append(tracked, t)
			}
		}
	}
	merged := append([]string(nil), base...)
	var warnings []string
	for _, e := range enc {
		conflict := ""
		for _, t := range tracked {
			if shouldIgnoreInternalDir(t, []string{e}) {
				conflict = t
				break
			}
		}
		if conflict != "" {
			warnings = append(warnings, fmt.Sprintf("snapshot ignore %q not applied: tracked path %q matches it", strings.TrimPrefix(e, anyDepthPrefix), conflict))
			continue
		}
		merged = append(merged, e)
	}
	return merged, warnings
}

func sortChanges(changes []FileChange) {
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Path != changes[j].Path {
			return changes[i].Path < changes[j].Path
		}
		if changes[i].Action != changes[j].Action {
			return changes[i].Action < changes[j].Action
		}
		return changes[i].OldPath < changes[j].OldPath
	})
}

func sortViolations(violations []Violation) {
	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Path != violations[j].Path {
			return violations[i].Path < violations[j].Path
		}
		if violations[i].Policy != violations[j].Policy {
			return violations[i].Policy < violations[j].Policy
		}
		return violations[i].Action < violations[j].Action
	})
}
