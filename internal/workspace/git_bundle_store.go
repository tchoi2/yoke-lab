package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
)

const (
	defaultMaxBundleBytes   int64 = 64 * 1024 * 1024
	defaultMaxDownloadBytes int64 = 64 * 1024 * 1024
	// defaultMaxManifestEntries bounds the entry count passed explicitly on fs.manifest.
	// Sized to fit inside the 48 MiB walk manifest / 64 MiB JSON-RPC frame budget
	// (~150 bytes/entry JSON) while supporting 100k-300k-entry repos incrementally;
	// repos exceeding the frame or entry cap cleanly fall back to full download.
	defaultMaxManifestEntries  int = 300000
	defaultMaxHistorySnapshots int = 2
	defaultUntrustedGitTimeout     = 15 * time.Second
	hydrateBundleFilename          = ".yoke-hydrate.bundle"
)

// GitBundleStoreConfig configures a remote Contract C3 GitBundleStore that
// hydrates local repositories into remote sandboxes via git bundles over Contract C2
// (WorkspaceExecutor) and enforces Item 1's Zone 1 Layer 4 pre-promote Diff gate
// and ExportGit engine with zero duplicated policy or diff logic.
type GitBundleStoreConfig struct {
	// ExecutorFactory resolves the C2 WorkspaceExecutor for a given workspace/env.
	// When nil, Executor is used for all workspaces.
	ExecutorFactory func(ctx context.Context, workspaceID, envID string) (executor.WorkspaceExecutor, error)
	// Executor is the default C2 WorkspaceExecutor when ExecutorFactory is nil.
	Executor executor.WorkspaceExecutor
	// RemoteWorkDir is the default relative workspace directory inside the remote sandbox (default ".").
	RemoteWorkDir string

	// ShadowRootDir is the Zone 1 parent directory (0700) for shadow local git worktrees.
	ShadowRootDir string
	// PrivateStoreDir is the Zone 1-private parent directory (0700) for bare git object stores.
	PrivateStoreDir string
	// FenceValidator validates LeaseFence tokens fail-closed on Snapshot, live Diff, and ExportGit (D4.4).
	FenceValidator FenceValidator
	// AllowUnfencedForTesting opts out of mandatory FenceValidator in tests only.
	AllowUnfencedForTesting bool `json:"-"`
	// EventSink receives trusted Zone 1 C6 workspace.promote_rejected events.
	EventSink adapter.EventSink
	// DefaultIgnoreInternalDirs lists harness runtime directories skipped during snapshots.
	DefaultIgnoreInternalDirs []string

	// MaxBundleBytes bounds uploaded hydrate bundle size (default 64 MiB).
	MaxBundleBytes int64
	// MaxDownloadBytes bounds remote candidate download size (default 64 MiB).
	MaxDownloadBytes int64
	// MaxManifestEntries bounds fs.manifest entry count passed explicitly by the host
	// (default 300000, matching the single-frame manifest budget; falls back on truncation or ErrLimitExceeded).
	MaxManifestEntries int
	// Now overrides the clock for deterministic timestamps in tests.
	Now func() time.Time
}

type remoteWorkspaceRecord struct {
	exec          executor.WorkspaceExecutor
	remoteWorkDir string
}

// GitBundleStore implements the 6-method Contract C3 WorkspaceStore interface for
// remote sandboxes (D4.3, D4.5), delegating policy binding, fencing, git-tree
// diff evaluation, C6 telemetry, and zero-TOCTOU git export directly to
// GitWorktreeStore in Zone 1.
type GitBundleStore struct {
	cfg   GitBundleStoreConfig
	inner *GitWorktreeStore

	mu                  sync.RWMutex
	persistSnapshots    bool
	maxHistorySnapshots int
	untrustedGitTimeout time.Duration
	remotes             map[string]*remoteWorkspaceRecord
	snapHistory         map[string]*remoteGitHistoryMeta
	manifestWorkDirs    map[string]string
	blobIndexes         map[string]map[string]string
	gitInternalDigests  map[string]map[string]map[string]bool
	wsLocks             map[string]*sync.Mutex
}

var _ WorkspaceStore = (*GitBundleStore)(nil)

// NewGitBundleStore constructs a remote C3 GitBundleStore backed by Zone 1's
// canonical GitWorktreeStore diff/export engine.
func NewGitBundleStore(cfg GitBundleStoreConfig) *GitBundleStore {
	if cfg.MaxBundleBytes <= 0 {
		cfg.MaxBundleBytes = defaultMaxBundleBytes
	}
	if cfg.MaxDownloadBytes <= 0 {
		cfg.MaxDownloadBytes = defaultMaxDownloadBytes
	}
	if cfg.MaxManifestEntries <= 0 {
		cfg.MaxManifestEntries = defaultMaxManifestEntries
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	inner := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:                   cfg.ShadowRootDir,
		PrivateStoreDir:           cfg.PrivateStoreDir,
		FenceValidator:            cfg.FenceValidator,
		EventSink:                 cfg.EventSink,
		DefaultIgnoreInternalDirs: cfg.DefaultIgnoreInternalDirs,
		Now:                       cfg.Now,
	})
	inner.allowUnfenced = cfg.AllowUnfencedForTesting
	return &GitBundleStore{
		cfg:                 cfg,
		inner:               inner,
		maxHistorySnapshots: defaultMaxHistorySnapshots,
		untrustedGitTimeout: defaultUntrustedGitTimeout,
		remotes:             make(map[string]*remoteWorkspaceRecord),
		snapHistory:         make(map[string]*remoteGitHistoryMeta),
		manifestWorkDirs:    make(map[string]string),
		blobIndexes:         make(map[string]map[string]string),
		gitInternalDigests:  make(map[string]map[string]map[string]bool),
		wsLocks:             make(map[string]*sync.Mutex),
	}
}

// workspaceLock returns a per-workspace mutex serializing snapshot capture,
// object pinning, history pruning, and git gc --prune=now on wsID (H1).
func (b *GitBundleStore) workspaceLock(wsID string) *sync.Mutex {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wsLocks == nil {
		b.wsLocks = make(map[string]*sync.Mutex)
	}
	m, ok := b.wsLocks[wsID]
	if !ok {
		m = &sync.Mutex{}
		b.wsLocks[wsID] = m
	}
	return m
}

// PreparedMaterialize holds the Zone 1 host-side shadow checkout, private bare
// object store, and verified hydrate bundle built strictly BEFORE creating a
// remote sandbox so local workspace failures never spin up a remote sandbox.
type PreparedMaterialize struct {
	store          *GitBundleStore
	WorkspaceID    string
	ObjectFormat   string
	remoteWorkDir  string
	mountHandle    MountHandle
	ws             *workspaceRecord
	bundleBytes    []byte
	bundleFetchRef string
	bundleSHA      string
	committed      bool
}

// Abort cleans up Zone 1 state allocated by PrepareMaterialize if remote
// sandbox creation or ApplyPreparedMaterialize does not succeed.
func (p *PreparedMaterialize) Abort() {
	if p == nil || p.committed || p.store == nil {
		return
	}
	p.committed = true
	_ = p.store.inner.Cleanup(context.Background(), p.WorkspaceID)
}

// PrepareMaterialize performs all Zone 1 local workspace validation, object-format
// detection, shadow checkout, private bare store initialization, and hydrate bundle
// construction without contacting any remote sandbox driver.
func (b *GitBundleStore) PrepareMaterialize(ctx context.Context, req MaterializeReq) (*PreparedMaterialize, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		wsID = "ws_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}

	remoteWorkDir := strings.TrimSpace(req.WorktreePath)
	if remoteWorkDir == "" && len(req.Bindings) > 0 {
		remoteWorkDir = strings.TrimSpace(req.Bindings[0].MountPath)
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

	// Validate all RepoBinding mount paths as safe relative remote paths and clear
	// MountPath on the cloned Bindings passed to Zone 1's GitWorktreeStore so Zone 1
	// shadow checkouts are ALWAYS placed strictly under ShadowRootDir.
	var innerBindings []RepoBinding
	if len(req.Bindings) > 0 {
		innerBindings = make([]RepoBinding, len(req.Bindings))
		for i, rb := range req.Bindings {
			if mp := strings.TrimSpace(rb.MountPath); mp != "" && mp != "." {
				if _, nerr := NormalizeRelPath(mp); nerr != nil {
					return nil, fmt.Errorf("%w: invalid binding mount_path %q: %v", ErrUnsafeRestore, mp, nerr)
				}
			}
			rb.MountPath = ""
			innerBindings[i] = rb
		}
	}

	// Materialize Zone 1 shadow checkout + Zone 1-private bare object store + bound Policy/SpecHash/Fence
	// using Item 1's exact GitWorktreeStore.Materialize (runs validateGitTreeBeforeCheckout,
	// filter-free materializeValidatedTree, and validateWorktreeOnDisk).
	// Fix #5: make Materialize idempotent if a prior first-turn attempt for wsID died before
	// capturing its first snapshot (stale in-memory record or lingering shadow worktree path).
	b.resetStaleWorkspaceBeforeMaterialize(ctx, wsID, req.RepoPath)

	innerReq := req
	innerReq.WorkspaceID = wsID
	innerReq.WorktreePath = ""
	innerReq.AttachExisting = false
	innerReq.Bindings = innerBindings

	mh, err := b.inner.Materialize(ctx, innerReq)
	if err != nil {
		return nil, err
	}

	cleanupOnErr := func() {
		_ = b.inner.Cleanup(context.Background(), wsID)
	}

	ws, err := b.inner.getWorkspace(wsID)
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	ref := strings.TrimSpace(req.Ref)
	if ref == "" && len(req.Bindings) > 0 {
		ref = strings.TrimSpace(req.Bindings[0].Ref)
	}
	if ref == "" {
		ref = "HEAD"
	}

	bundleBytes, bundleFetchRef, err := b.createHydrateBundle(ctx, ws, ref)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("create hydrate git bundle: %w", err)
	}
	if int64(len(bundleBytes)) > b.cfg.MaxBundleBytes {
		cleanupOnErr()
		return nil, fmt.Errorf("hydrate git bundle (%d bytes) exceeds max_bundle_bytes %d",
			len(bundleBytes), b.cfg.MaxBundleBytes)
	}

	sum := sha256.Sum256(bundleBytes)
	bundleSHA := hex.EncodeToString(sum[:])

	// Seed per-workspace host-verified blob index from Zone 1's validated baseline tree
	// AND import the host-created hydrate bundle into ws.privateGitDir so even the first
	// remote snapshot after Materialize transfers 0 unchanged file bytes and 0 unchanged commit bytes.
	b.seedBlobIndexFromShadowTree(ctx, ws, mh.BaseTreeOID)
	b.importHydrateBundleIntoPrivateStore(ctx, ws, bundleBytes, bundleFetchRef)

	return &PreparedMaterialize{
		store:          b,
		WorkspaceID:    wsID,
		ObjectFormat:   ws.objectFormat,
		remoteWorkDir:  remoteWorkDir,
		mountHandle:    mh,
		ws:             ws,
		bundleBytes:    bundleBytes,
		bundleFetchRef: bundleFetchRef,
		bundleSHA:      bundleSHA,
	}, nil
}

// ApplyPreparedMaterialize uploads and extracts a host-prepared hydrate bundle into
// execClient, verifies the hydrated remote working tree OID byte-for-byte against Zone 1,
// and binds the remote workspace record. On error, prep.Abort() is invoked automatically.
func (b *GitBundleStore) ApplyPreparedMaterialize(
	ctx context.Context,
	prep *PreparedMaterialize,
	execClient executor.WorkspaceExecutor,
) (MountHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if prep == nil || prep.ws == nil {
		return MountHandle{}, fmt.Errorf("%w: nil PreparedMaterialize", ErrInvalidRequest)
	}
	if execClient == nil {
		prep.Abort()
		return MountHandle{}, fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	if err := checkGitWorkspaceSupported(execClient); err != nil {
		prep.Abort()
		return MountHandle{}, err
	}

	wsID := prep.WorkspaceID
	ws := prep.ws
	mh := prep.mountHandle
	remoteWorkDir := prep.remoteWorkDir

	bundleDest := hydrateBundleFilename
	if remoteWorkDir != "." {
		bundleDest = path.Join(remoteWorkDir, hydrateBundleFilename)
	}

	if _, err := execClient.Upload(ctx, executor.UploadReq{
		DestPath: bundleDest,
		Data:     prep.bundleBytes,
		Mode:     0o600,
		SHA256:   prep.bundleSHA,
		IsBundle: true,
	}); err != nil {
		prep.Abort()
		return MountHandle{}, fmt.Errorf("upload hydrate git bundle to remote sandbox: %w", err)
	}

	if err := extractHydrateBundleRemote(ctx, execClient, remoteWorkDir, prep.bundleFetchRef, ws.objectFormat); err != nil {
		// Best-effort cleanup of uploaded bundle inside remote sandbox on failure.
		_, _ = execClient.Exec(context.Background(), executor.ExecReq{
			Cwd:  remoteWorkDir,
			Argv: []string{"rm", "-f", hydrateBundleFilename},
		})
		prep.Abort()
		return MountHandle{}, fmt.Errorf("extract hydrate git bundle in remote sandbox: %w", err)
	}

	// Capture the remote baseline working tree and remote `.git/` internals inventory,
	// verifying that the hydrated remote tree matches Zone 1's validated baseline OID byte-for-byte
	// and that required `.git/` internals were returned with expected baseline entry kinds.
	remoteCaptured, remoteInternals, err := b.captureRemoteTreeIncremental(ctx, ws, execClient, remoteWorkDir)
	if err != nil {
		prep.Abort()
		return MountHandle{}, fmt.Errorf("verify hydrated remote baseline: %w", err)
	}
	if dotGitEnt, ok := remoteInternals.Entries["remote:.git"]; !ok || dotGitEnt.Kind != "dir" {
		prep.Abort()
		return MountHandle{}, fmt.Errorf("%w: hydrated remote baseline missing .git directory entry", ErrUnsafeRestore)
	}
	if headEnt, ok := remoteInternals.Entries["remote:.git/HEAD"]; !ok || headEnt.Kind != "file" {
		prep.Abort()
		return MountHandle{}, fmt.Errorf("%w: hydrated remote baseline missing .git/HEAD file entry", ErrUnsafeRestore)
	}
	if cfgEnt, ok := remoteInternals.Entries["remote:.git/config"]; !ok || cfgEnt.Kind != "file" {
		prep.Abort()
		return MountHandle{}, fmt.Errorf("%w: hydrated remote baseline missing .git/config file entry", ErrUnsafeRestore)
	}
	if len(remoteCaptured.forbiddenGitPaths) > 0 || len(remoteCaptured.forbiddenBackslashPaths) > 0 {
		prep.Abort()
		return MountHandle{}, fmt.Errorf("%w: hydrated remote baseline contains forbidden paths", ErrUnsafeRestore)
	}
	if remoteCaptured.treeOID != mh.BaseTreeOID {
		prep.Abort()
		return MountHandle{}, fmt.Errorf("%w: hydrated remote tree OID %s does not match Zone 1 baseline %s",
			ErrUnsafeRestore, remoteCaptured.treeOID, mh.BaseTreeOID)
	}

	// Bind the remote `.git/` internals baseline onto Zone 1's immutable base snapshot record
	// so any subsequent remote `.git/` tampering (hooks, config, alternates, replace refs, etc.)
	// is caught by Item 1's diffGitInternals engine.
	b.inner.mu.Lock()
	if baseSnap, ok := b.inner.snapshots[mh.BaseSnapshotID]; ok {
		baseSnap.gitInternals = remoteInternals
		baseSnap.meta.GitInternalsHash = remoteInternals.Digest
	}
	b.inner.mu.Unlock()

	b.mu.Lock()
	b.remotes[wsID] = &remoteWorkspaceRecord{
		exec:          execClient,
		remoteWorkDir: remoteWorkDir,
	}
	b.mu.Unlock()

	if b.persistsSnapshots() {
		if perr := b.saveWorkspaceManifest(wsID, remoteWorkDir); perr != nil {
			prep.Abort()
			b.mu.Lock()
			delete(b.remotes, wsID)
			b.mu.Unlock()
			return MountHandle{}, fmt.Errorf("persist remote workspace manifest: %w", perr)
		}
	}

	prep.committed = true
	mh.WorktreePath = remoteWorkDir
	return mh, nil
}

// Materialize validates the local source repository and ref with Item 1's restore
// hardening (validateGitTreeBeforeCheckout), creates a Zone 1 shadow worktree and
// private bare git object store, builds a git bundle of the baseline commit,
// uploads it via C2 WorkspaceExecutor.Upload, extracts it inside the remote sandbox
// via C2 WorkspaceExecutor.Exec, and captures + verifies the remote baseline snapshot
// and `.git/` internals inventory.
func (b *GitBundleStore) Materialize(ctx context.Context, req MaterializeReq) (MountHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return MountHandle{}, err
	}

	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		wsID = "ws_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}
	req.WorkspaceID = wsID

	execClient, err := b.resolveExecutor(ctx, wsID, strings.TrimSpace(req.EnvID))
	if err != nil {
		return MountHandle{}, err
	}
	if err := checkGitWorkspaceSupported(execClient); err != nil {
		return MountHandle{}, err
	}

	prep, err := b.PrepareMaterialize(ctx, req)
	if err != nil {
		return MountHandle{}, err
	}
	return b.ApplyPreparedMaterialize(ctx, prep, execClient)
}

// Snapshot validates the single-writer session LeaseFence fail-closed (D4.4),
// pulls the remote workspace state (working tree + modes + symlinks + `.git/`
// internals) back to Zone 1 via C2 WorkspaceExecutor.Download, hashes it strictly
// into Zone 1's private bare git object store, and records an immutable Snapshot.
func (b *GitBundleStore) Snapshot(ctx context.Context, req SnapshotReq) (Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}

	ws, rws, err := b.getRemoteWorkspace(req.WorkspaceID)
	if err != nil {
		return Snapshot{}, err
	}
	if err := checkGitWorkspaceSupported(rws.exec); err != nil {
		return Snapshot{}, err
	}
	if err := b.inner.validateFence(ctx, ws, req.Fence, true); err != nil {
		return Snapshot{}, err
	}

	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = SnapshotKindFilesystem
	}
	if kind != SnapshotKindFilesystem && kind != SnapshotKindMemory {
		return Snapshot{}, fmt.Errorf("%w: unsupported snapshot kind %q", ErrInvalidRequest, kind)
	}

	rec, err := b.captureRemoteSnapshot(ctx, ws, rws, kind, req.Fence.FenceToken)
	if err != nil {
		return Snapshot{}, err
	}
	return rec.meta, nil
}

// Fork is part of the canonical Contract C3 WorkspaceStore interface and is
// deferred past v1.
func (b *GitBundleStore) Fork(ctx context.Context, req ForkReq) (Workspace, error) {
	return b.inner.Fork(ctx, req)
}

// Rewind verifies that req.CheckpointID exists in Zone 1's private store, validates
// the single-writer fence, and updates the workspace's active snapshot pointer so
// subsequent Diff/Promote/Rehydrate operations target that verified snapshot.
// Remote sandbox recycling is orchestrated by the caller through the snapshot-then-destroy path.
func (b *GitBundleStore) Rewind(ctx context.Context, req RewindReq) (Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	wsID := strings.TrimSpace(req.WorkspaceID)
	snapID := strings.TrimSpace(req.CheckpointID)
	if wsID == "" {
		return Snapshot{}, fmt.Errorf("%w: empty workspace_id", ErrWorkspaceNotFound)
	}
	_ = b.ensureLoaded(wsID)
	ws, err := b.inner.getWorkspace(wsID)
	if err != nil {
		return Snapshot{}, err
	}
	if err := b.inner.validateFence(ctx, ws, req.Fence, true); err != nil {
		return Snapshot{}, err
	}
	if err := b.VerifySnapshot(ctx, wsID, snapID); err != nil {
		return Snapshot{}, err
	}
	rec, err := b.inner.getSnapshot(wsID, snapID)
	if err != nil {
		return Snapshot{}, err
	}
	b.inner.mu.Lock()
	ws.latestSnapshotID = rec.meta.SnapshotID
	b.inner.mu.Unlock()
	if b.persistsSnapshots() {
		rwd := ""
		b.mu.RLock()
		if rws, ok := b.remotes[wsID]; ok {
			rwd = rws.remoteWorkDir
		} else {
			rwd = b.manifestWorkDirs[wsID]
		}
		b.mu.RUnlock()
		if perr := b.saveWorkspaceManifest(wsID, rwd); perr != nil {
			return Snapshot{}, fmt.Errorf("persist remote workspace manifest after rewind: %w", perr)
		}
	}
	return rec.meta, nil
}

// Diff evaluates a remote workspace candidate against its Zone 1 baseline using
// Item 1's exact GitWorktreeStore.Diff engine (enforcing bound PathPolicy + SpecHash,
// D4.4 LeaseFence on live capture, all 7 mutation classes, fail-closed semantics,
// and trusted Zone 1 C6 workspace.promote_rejected telemetry).
func (b *GitBundleStore) Diff(ctx context.Context, req DiffReq) (DiffReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(req.CandidateSnapshotID) != "" {
		_ = b.ensureLoaded(req.WorkspaceID)
		return b.inner.Diff(ctx, req)
	}

	ws, rws, err := b.getRemoteWorkspace(req.WorkspaceID)
	if err != nil {
		return b.inner.Diff(ctx, req)
	}

	// Pre-check bound policy / spec_hash mismatch before contacting the remote sandbox,
	// delegating rejection formatting and C6 emission to GitWorktreeStore.Diff.
	if (!req.Policy.IsZero() && !req.Policy.Equal(ws.boundPolicy)) ||
		(strings.TrimSpace(req.SpecHash) != "" && ws.boundSpecHash != "" && strings.TrimSpace(req.SpecHash) != ws.boundSpecHash) {
		req.CandidateSnapshotID = ws.baseSnapshotID
		return b.inner.Diff(ctx, req)
	}

	if ferr := b.inner.validateFence(ctx, ws, req.Fence, true); ferr != nil {
		baseID := strings.TrimSpace(req.BaseSnapshotID)
		if baseID == "" {
			baseID = ws.baseSnapshotID
		}
		return DiffReport{
			WorkspaceID:    ws.id,
			BaseSnapshotID: baseID,
			Blocked:        true,
			Error:          ferr.Error(),
		}, ferr
	}

	candSnap, cerr := b.captureRemoteSnapshot(ctx, ws, rws, SnapshotKindFilesystem, req.Fence.FenceToken)
	if cerr != nil {
		baseID := strings.TrimSpace(req.BaseSnapshotID)
		if baseID == "" {
			baseID = ws.baseSnapshotID
		}
		rep := DiffReport{
			WorkspaceID:    ws.id,
			BaseSnapshotID: baseID,
			Blocked:        true,
			Error:          cerr.Error(),
			Violations: []Violation{{
				Path:   ".",
				Policy: "denied_paths",
				Action: "fail_closed",
				Detail: cerr.Error(),
			}},
		}
		b.inner.emitPromoteRejected(req.EventSink, rep, req.EventMeta)
		return rep, cerr
	}

	req.CandidateSnapshotID = candSnap.meta.SnapshotID
	return b.inner.Diff(ctx, req)
}

// ExportGit validates the session LeaseFence fail-closed, runs Item 1's Layer 4
// pre-promote Diff gate against the immutable baseline snapshot, refuses promotion
// with ErrPromotionRejected + C6 workspace.promote_rejected on any violation or error,
// and exports the exact verified immutable snapshot tree OID into the local git
// repository (branch with --no-deref, patch, or bundle) with zero TOCTOU.
func (b *GitBundleStore) ExportGit(ctx context.Context, req ExportGitReq) (ExportResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(req.CandidateSnapshotID) != "" {
		_ = b.ensureLoaded(req.WorkspaceID)
		return b.inner.ExportGit(ctx, req)
	}

	ws, rws, err := b.getRemoteWorkspace(req.WorkspaceID)
	if err != nil {
		return b.inner.ExportGit(ctx, req)
	}

	if ferr := b.inner.validateFence(ctx, ws, req.Fence, true); ferr != nil {
		return ExportResult{}, ferr
	}
	if reqBase := strings.TrimSpace(req.BaseSnapshotID); reqBase != "" && reqBase != ws.baseSnapshotID {
		return b.inner.ExportGit(ctx, req)
	}
	if (!req.Policy.IsZero() && !req.Policy.Equal(ws.boundPolicy)) ||
		(strings.TrimSpace(req.SpecHash) != "" && ws.boundSpecHash != "" && strings.TrimSpace(req.SpecHash) != ws.boundSpecHash) {
		req.CandidateSnapshotID = ws.baseSnapshotID
		return b.inner.ExportGit(ctx, req)
	}

	candSnap, cerr := b.captureRemoteSnapshot(ctx, ws, rws, SnapshotKindFilesystem, req.Fence.FenceToken)
	if cerr != nil {
		rep := DiffReport{
			WorkspaceID:    ws.id,
			BaseSnapshotID: ws.baseSnapshotID,
			Blocked:        true,
			Error:          cerr.Error(),
			Violations: []Violation{{
				Path:   ".",
				Policy: "denied_paths",
				Action: "fail_closed",
				Detail: cerr.Error(),
			}},
		}
		b.inner.emitPromoteRejected(req.EventSink, rep, req.EventMeta)
		return ExportResult{
			WorkspaceID:    ws.id,
			BaseSnapshotID: ws.baseSnapshotID,
			TargetRef:      strings.TrimSpace(req.TargetRef),
			Format:         req.Format,
			Diff:           rep,
		}, fmt.Errorf("%w: %w", ErrPromotionRejected, cerr)
	}

	req.CandidateSnapshotID = candSnap.meta.SnapshotID
	return b.inner.ExportGit(ctx, req)
}

// Cleanup removes the Zone 1 shadow worktree, private object store, persisted manifest, and remote binding.
func (b *GitBundleStore) Cleanup(ctx context.Context, workspaceID string) error {
	wsID := strings.TrimSpace(workspaceID)
	_ = b.ensureLoaded(wsID)
	b.mu.Lock()
	delete(b.remotes, wsID)
	delete(b.blobIndexes, wsID)
	delete(b.gitInternalDigests, wsID)
	b.mu.Unlock()
	err := b.inner.Cleanup(ctx, wsID)
	if mp := b.manifestPath(wsID); mp != "" {
		_ = os.Remove(mp)
	}
	if bp := b.blobIndexPath(wsID); bp != "" {
		_ = os.Remove(bp)
	}
	return err
}

// Close releases in-memory workspace bindings. When snapshot persistence is disabled
// (the default), it also removes all managed shadow worktrees and Zone 1 private object
// stores. When SetPersistSnapshots(true) is enabled, Zone 1 snapshot stores remain on disk
// across restarts so sleeping remote agents can rehydrate on next wake.
func (b *GitBundleStore) Close(ctx context.Context) error {
	b.mu.Lock()
	persist := b.persistSnapshots
	b.remotes = make(map[string]*remoteWorkspaceRecord)
	b.mu.Unlock()
	if persist {
		return nil
	}
	return b.inner.Close(ctx)
}

// SetPersistSnapshots enables or disables persisting Zone 1 workspace/snapshot manifests
// under PrivateStoreDir and keeping them intact across Close().
func (b *GitBundleStore) SetPersistSnapshots(enable bool) {
	b.mu.Lock()
	b.persistSnapshots = enable
	b.mu.Unlock()
}

func (b *GitBundleStore) persistsSnapshots() bool {
	b.mu.RLock()
	p := b.persistSnapshots
	b.mu.RUnlock()
	return p
}

// SetExecutorFactory replaces the C2 WorkspaceExecutor factory used by Materialize/Rehydrate.
func (b *GitBundleStore) SetExecutorFactory(fn func(ctx context.Context, workspaceID, envID string) (executor.WorkspaceExecutor, error)) {
	b.mu.Lock()
	b.cfg.ExecutorFactory = fn
	b.mu.Unlock()
}

func (b *GitBundleStore) resolveExecutor(ctx context.Context, workspaceID, envID string) (executor.WorkspaceExecutor, error) {
	b.mu.RLock()
	factory := b.cfg.ExecutorFactory
	defExec := b.cfg.Executor
	b.mu.RUnlock()
	if factory != nil {
		ex, err := factory(ctx, workspaceID, envID)
		if err != nil {
			return nil, fmt.Errorf("resolve remote workspace executor: %w", err)
		}
		if ex == nil {
			return nil, fmt.Errorf("%w: executor factory returned nil", ErrInvalidRequest)
		}
		return ex, nil
	}
	if defExec == nil {
		return nil, fmt.Errorf("%w: GitBundleStore requires Executor or ExecutorFactory", ErrInvalidRequest)
	}
	return defExec, nil
}

func (b *GitBundleStore) getRemoteWorkspace(wsID string) (*workspaceRecord, *remoteWorkspaceRecord, error) {
	ws, err := b.inner.getWorkspace(wsID)
	if err != nil {
		return nil, nil, err
	}
	b.mu.RLock()
	rws, ok := b.remotes[ws.id]
	b.mu.RUnlock()
	if !ok {
		return nil, nil, fmt.Errorf("%w: remote binding for %q", ErrWorkspaceNotFound, ws.id)
	}
	return ws, rws, nil
}

func (b *GitBundleStore) createHydrateBundle(ctx context.Context, ws *workspaceRecord, ref string) ([]byte, string, error) {
	tmpDir, err := os.MkdirTemp("", "yoke-bundle-hydrate-*")
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	bndPath := filepath.Join(tmpDir, "hydrate.bundle")

	// Prefer bundling the exact source ref from the local repo when it is a symbolic ref or HEAD
	// so commit history is preserved without modifying any ref in the local repository.
	bundleRef := ""
	if ref == "HEAD" {
		bundleRef = "HEAD"
	} else if symOut, serr := runGit(ctx, ws.repoPath, nil, nil, "rev-parse", "--symbolic-full-name", ref); serr == nil {
		if sr := strings.TrimSpace(string(symOut)); sr != "" {
			bundleRef = sr
		}
	}

	if bundleRef != "" {
		if _, err := runGit(ctx, ws.repoPath, nil, nil, "bundle", "create", bndPath, bundleRef); err == nil {
			raw, rerr := os.ReadFile(bndPath)
			if rerr != nil {
				return nil, "", rerr
			}
			if verr := verifyBundleObjectFormat(raw, ws.objectFormat); verr != nil {
				return nil, "", verr
			}
			return raw, bundleRef, nil
		}
	}

	// Fallback for detached commit SHAs: bundle the verified Zone 1 baseline commit
	// from ws.privateGitDir without touching any refs in the local repository.
	const fallbackRef = "refs/heads/baseline"
	ws.exportMu.Lock()
	defer ws.exportMu.Unlock()

	if _, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "--no-deref", fallbackRef, ws.privateBaseCommitOID); err != nil {
		return nil, "", err
	}
	defer func() {
		_, _ = runGit(context.Background(), "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "-d", fallbackRef)
	}()
	if _, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "bundle", "create", bndPath, fallbackRef); err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(bndPath)
	if err != nil {
		return nil, "", err
	}
	if verr := verifyBundleObjectFormat(raw, ws.objectFormat); verr != nil {
		return nil, "", verr
	}
	return raw, fallbackRef, nil
}

func extractHydrateBundleRemote(ctx context.Context, ex executor.WorkspaceExecutor, remoteWorkDir, bundleFetchRef, objectFormat string) error {
	fmtName, err := validateObjectFormat(objectFormat)
	if err != nil {
		return err
	}
	if err := checkRemoteGitSupportsFormat(ctx, ex, remoteWorkDir, fmtName); err != nil {
		return err
	}
	initFmtArgs, err := gitInitObjectFormatArgs(fmtName)
	if err != nil {
		return err
	}
	gitHardened := []string{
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
	gitEnv := map[string]string{
		"GIT_CONFIG_NOSYSTEM":    "1",
		"GIT_CONFIG_GLOBAL":      "/dev/null",
		"GIT_NO_REPLACE_OBJECTS": "1",
		"GIT_GRAFT_FILE":         "/dev/null",
		"GIT_TERMINAL_PROMPT":    "0",
	}
	if fmtName == ObjectFormatSHA1 {
		gitEnv["GIT_DEFAULT_HASH"] = ObjectFormatSHA1
	}

	runStep := func(label string, argv []string) error {
		resp, err := ex.Exec(ctx, executor.ExecReq{
			Cwd:  remoteWorkDir,
			Argv: argv,
			Env:  gitEnv,
		})
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if resp.ExitCode != 0 {
			return fmt.Errorf("%s exited %d: %s", label, resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
		}
		return nil
	}

	// Refuse to hydrate into a remote directory that already contains `.git` so
	// pre-existing `.git/config` smudge/process filters in reused sandboxes can never run.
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
		return fmt.Errorf("verify clean remote target directory exited %d: %s", preCheck.ExitCode, strings.TrimSpace(preCheck.Stderr+preCheck.Stdout))
	}

	initArgs := append(append([]string(nil), gitHardened...), "init", "-q", "--template=")
	initArgs = append(initArgs, initFmtArgs...)
	if err := runStep("remote git init", initArgs); err != nil {
		return err
	}
	if err := runStep("remote git fetch bundle", append(append([]string(nil), gitHardened...), "fetch", "-q", hydrateBundleFilename, bundleFetchRef)); err != nil {
		return err
	}
	if err := runStep("remote git checkout", append(append([]string(nil), gitHardened...), "checkout", "-q", "--detach", "FETCH_HEAD")); err != nil {
		return err
	}
	if err := runStep("remove hydrate bundle", []string{"rm", "-f", hydrateBundleFilename}); err != nil {
		return err
	}
	return nil
}

func (b *GitBundleStore) captureRemoteSnapshot(
	ctx context.Context,
	ws *workspaceRecord,
	rws *remoteWorkspaceRecord,
	kind string,
	fenceToken int64,
) (*snapshotRecord, error) {
	if ws.privateGitDir == "" {
		return nil, fmt.Errorf("workspace %q missing Zone 1 private object store", ws.id)
	}
	// H1: serialize snapshot capture (unpinned loose blob/tree creation + ref pinning)
	// with history pruning & git gc --prune=now on the same workspace.
	wsMu := b.workspaceLock(ws.id)
	wsMu.Lock()
	defer wsMu.Unlock()

	captured, gitInternals, err := b.captureRemoteTreeIncremental(ctx, ws, rws.exec, rws.remoteWorkDir)
	if err != nil {
		return nil, fmt.Errorf("capture remote working tree: %w", err)
	}

	now := b.inner.now()
	snapID := "snap_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]

	// Pin the captured snapshot tree as a commit under refs/yoke/snapshots/<snapID> inside
	// Zone 1's private bare git object store so it is GC-safe and directly rehydratable.
	snapCommitOID, cerr := b.pinSnapshotCommit(ctx, ws, snapID, captured.treeOID, now)
	if cerr != nil {
		return nil, fmt.Errorf("pin remote snapshot commit: %w", cerr)
	}

	// Item 11 + Bug C: capture git commit history (HEAD + local branches/tags) separately from
	// the working-tree snapshot with fsckObjects=true, size cap, and bounded timeout. Any
	// malformed/oversized/failing history bundle is rejected cleanly without harming Zone 1's
	// authoritative tree snapshot.
	gitHist, histErr := b.captureRemoteGitHistory(ctx, ws, rws, snapID)
	if histErr != nil && b.cfg.EventSink != nil {
		b.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "workspace.history_bundle_rejected",
			Trusted:       true,
			Payload: map[string]any{
				"workspace_id": ws.id,
				"snapshot_id":  snapID,
				"error":        histErr.Error(),
			},
		})
	}

	b.inner.mu.Lock()
	parentID := ws.latestSnapshotID
	rec := &snapshotRecord{
		meta: Snapshot{
			SchemaVersion:    SchemaVersionC3,
			SnapshotID:       snapID,
			ParentSnapshotID: parentID,
			WorkspaceID:      ws.id,
			Kind:             kind,
			StorageRef:       captured.treeOID,
			TreeOID:          captured.treeOID,
			CommitOID:        snapCommitOID,
			ObjectFormat:     ws.objectFormat,
			GitInternalsHash: gitInternals.Digest,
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
	b.inner.snapshots[snapID] = rec
	ws.latestSnapshotID = snapID
	b.inner.mu.Unlock()

	if gitHist != nil {
		b.mu.Lock()
		if b.snapHistory == nil {
			b.snapHistory = make(map[string]*remoteGitHistoryMeta)
		}
		b.snapHistory[snapID] = gitHist
		b.mu.Unlock()
	}

	// Bug B: bound host disk by retaining history bundles and refs/yoke/snap-head/* for
	// only the latest MaxHistorySnapshots (default 2) snapshots and GCing pruned objects.
	b.pruneOldRemoteGitHistory(ctx, ws)

	if b.persistsSnapshots() {
		if perr := b.saveWorkspaceManifest(ws.id, rws.remoteWorkDir); perr != nil {
			return nil, fmt.Errorf("persist remote snapshot manifest: %w", perr)
		}
	}

	return rec, nil
}

// downloadAndHashRemote pulls the complete remote workspace entries (regular files
// + modes, symlinks + raw targets, untracked/ignored files, and `.git/` internals)
// via C2 WorkspaceExecutor.Download and hashes them strictly into Zone 1's private
// bare git object store WITHOUT writing untrusted entries onto the Zone 1 filesystem.
type gitWorkspaceCapabilityChecker interface {
	SupportsGitWorkspace() bool
}

func checkGitWorkspaceSupported(ex executor.WorkspaceExecutor) error {
	if checker, ok := ex.(gitWorkspaceCapabilityChecker); ok && !checker.SupportsGitWorkspace() {
		return fmt.Errorf("remote sandbox driver explicitly advertises git_workspace=false: %w", executor.ErrNotSupported)
	}
	return nil
}

func (b *GitBundleStore) downloadAndHashRemote(
	ctx context.Context,
	ws *workspaceRecord,
	ex executor.WorkspaceExecutor,
	remoteWorkDir string,
) (capturedTree, *gitInternalsInventory, error) {
	if err := checkGitWorkspaceSupported(ex); err != nil {
		return capturedTree{}, nil, err
	}
	var paths []string
	if remoteWorkDir != "" && remoteWorkDir != "." {
		paths = []string{remoteWorkDir}
	}

	dlResp, err := ex.Download(ctx, executor.DownloadReq{
		Paths:               paths,
		AsGitBundle:         false,
		IncludeGitInternals: true,
		IgnoreDirs:          driverIgnoreDirs(ws.ignoreInternalDirs),
		MaxBytes:            b.cfg.MaxDownloadBytes,
	})
	if err != nil {
		return capturedTree{}, nil, fmt.Errorf("remote workspace download: %w", err)
	}
	if dlResp.Truncated {
		return capturedTree{}, nil, fmt.Errorf("remote workspace download truncated at %d bytes (fail-closed)", b.cfg.MaxDownloadBytes)
	}

	out := capturedTree{
		symlinks:                make(map[string]string),
		files:                   make(map[string]bool),
		forbiddenGitPaths:       make(map[string]string),
		forbiddenBackslashPaths: make(map[string]string),
	}
	gitInv := &gitInternalsInventory{
		WorktreeGitDir: "remote:.git",
		CommonGitDir:   "remote:.git",
		Entries:        make(map[string]gitInternalEntry),
	}

	entries := make([]executor.DownloadEntry, len(dlResp.Entries))
	copy(entries, dlResp.Entries)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	prefix := ""
	if remoteWorkDir != "" && remoteWorkDir != "." {
		prefix = remoteWorkDir + "/"
	}

	var items []indexItem
	seenTreePaths := make(map[string]bool, len(entries))
	seenGitKeys := make(map[string]bool)
	var totalDecodedBytes int64
	indexDirty := false

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return capturedTree{}, nil, err
		}
		totalDecodedBytes += int64(len(e.Data)) + int64(len(e.SymlinkTarget))
		if b.cfg.MaxDownloadBytes > 0 && totalDecodedBytes > b.cfg.MaxDownloadBytes {
			return capturedTree{}, nil, fmt.Errorf("remote workspace download payload (%d bytes) exceeds max_download_bytes %d (fail-closed)",
				totalDecodedBytes, b.cfg.MaxDownloadBytes)
		}
		rawPath := e.Path
		if strings.ContainsRune(rawPath, 0) {
			return capturedTree{}, nil, fmt.Errorf("%w: remote entry path contains NUL byte", ErrUnsafeRestore)
		}
		if prefix != "" {
			if rawPath == remoteWorkDir && e.Kind == "dir" {
				continue
			}
			if !strings.HasPrefix(rawPath, prefix) {
				return capturedTree{}, nil, fmt.Errorf("%w: remote entry %q escapes remote work_dir %q", ErrUnsafeRestore, rawPath, remoteWorkDir)
			}
			rawPath = strings.TrimPrefix(rawPath, prefix)
			if rawPath == "" {
				continue
			}
		}

		// 1. Protected `.git` entry and `.git/...` internals inventory (re-hashed strictly in Zone 1).
		if rawPath == ".git" || strings.HasPrefix(rawPath, ".git/") {
			if rawPath != ".git" {
				if _, nerr := NormalizeRelPath(rawPath); nerr != nil {
					return capturedTree{}, nil, fmt.Errorf("%w: invalid remote .git internal path %q: %v", ErrUnsafeRestore, rawPath, nerr)
				}
			}
			key := "remote:" + rawPath
			if seenGitKeys[key] {
				return capturedTree{}, nil, fmt.Errorf("%w: duplicate remote .git internal entry %q", ErrUnsafeRestore, rawPath)
			}
			seenGitKeys[key] = true

			ge := gitInternalEntry{
				LogicalPath:   rawPath,
				Kind:          e.Kind,
				Mode:          fs.FileMode(e.Mode).Perm(),
				SymlinkTarget: e.SymlinkTarget,
			}
			if e.Kind == "file" {
				sum := sha256.Sum256(e.Data)
				ge.SHA256 = hex.EncodeToString(sum[:])
				if b.recordVerifiedGitInternal(ws.id, rawPath, e.Data) {
					indexDirty = true
				}
			}
			gitInv.Entries[key] = ge
			continue
		}

		// 2. Working-tree entries.
		hasBackslash := strings.ContainsRune(rawPath, '\\')
		isGitVar := IsGitInternalPath(rawPath)

		if e.Kind == "dir" {
			if hasBackslash {
				out.forbiddenBackslashPaths[rawPath] = "add"
			}
			if isGitVar {
				out.forbiddenGitPaths[rawPath] = "add"
			}
			if !hasBackslash && !isGitVar {
				if _, nerr := NormalizeRelPath(rawPath); nerr != nil {
					return capturedTree{}, nil, fmt.Errorf("%w: invalid remote directory path %q: %v", ErrUnsafeRestore, rawPath, nerr)
				}
			}
			continue
		}
		if e.Kind != "file" && e.Kind != "symlink" {
			return capturedTree{}, nil, fmt.Errorf("%w: unsupported special file %q (kind=%q) in remote workspace",
				ErrUnsafeRestore, rawPath, e.Kind)
		}

		// Record backslash paths and NTFS/HFS/case `.git` variants directly without passing
		// them to git update-index (matching Item 1 captureWorkingTree).
		if hasBackslash || isGitVar {
			action := "add"
			if e.Kind == "symlink" {
				action = "symlink"
			}
			if hasBackslash {
				out.forbiddenBackslashPaths[rawPath] = action
			}
			if isGitVar {
				out.forbiddenGitPaths[rawPath] = action
			}
			continue
		}

		normRel, nerr := NormalizeRelPath(rawPath)
		if nerr != nil {
			return capturedTree{}, nil, fmt.Errorf("%w: invalid remote workspace path %q: %v", ErrUnsafeRestore, rawPath, nerr)
		}
		if shouldIgnoreInternalDir(normRel, ws.ignoreInternalDirs) {
			continue
		}
		if seenTreePaths[normRel] {
			return capturedTree{}, nil, fmt.Errorf("%w: duplicate remote workspace path %q", ErrUnsafeRestore, normRel)
		}
		seenTreePaths[normRel] = true

		if e.Kind == "symlink" {
			oid, berr := writeLooseGitBlob(ws.privateGitDir, ws.objectFormat, []byte(e.SymlinkTarget))
			if berr != nil {
				return capturedTree{}, nil, fmt.Errorf("hash remote symlink %q: %w", normRel, berr)
			}
			out.symlinks[normRel] = e.SymlinkTarget
			out.allTreePaths = append(out.allTreePaths, normRel)
			items = append(items, indexItem{mode: "120000", oid: oid, rel: normRel})
			continue
		}

		oid, berr := writeLooseGitBlob(ws.privateGitDir, ws.objectFormat, e.Data)
		if berr != nil {
			return capturedTree{}, nil, fmt.Errorf("hash remote file %q: %w", normRel, berr)
		}
		if b.recordVerifiedBlob(ws.id, e.Data, oid) {
			indexDirty = true
		}
		gitMode := "100644"
		if fs.FileMode(e.Mode).Perm()&0o111 != 0 {
			gitMode = "100755"
		}
		out.files[normRel] = true
		out.allTreePaths = append(out.allTreePaths, normRel)
		items = append(items, indexItem{mode: gitMode, oid: oid, rel: normRel})
	}

	// Fail closed if required `.git` internals are missing (defeats drivers that ignore
	// IncludeGitInternals: true as well as remote `.git/` deletion or tampering), EXCEPT
	// when a sha256 workspace was explicitly rehydrated via direct tree-only fallback on
	// an old-git sandbox image where no `.git` directory is created.
	if !ws.allowAbsentRemoteGitDir {
		for _, reqKey := range []string{"remote:.git", "remote:.git/HEAD", "remote:.git/config"} {
			if _, ok := gitInv.Entries[reqKey]; !ok {
				return capturedTree{}, nil, fmt.Errorf("%w: remote workspace snapshot missing required %s internal entry", ErrUnsafeRestore, strings.TrimPrefix(reqKey, "remote:"))
			}
		}
	}

	treeOID, err := b.writeRemoteSnapshotTree(ctx, ws, items)
	if err != nil {
		return capturedTree{}, nil, fmt.Errorf("write remote snapshot tree: %w", err)
	}
	out.treeOID = treeOID
	gitInv.Digest = digestGitInternals(gitInv.Entries)
	if indexDirty && b.persistsSnapshots() {
		_ = b.saveWorkspaceBlobIndex(ws.id, ws.objectFormat)
	}
	return out, gitInv, nil
}

func (b *GitBundleStore) writeRemoteSnapshotTree(ctx context.Context, ws *workspaceRecord, items []indexItem) (string, error) {
	return writeIndexItemsToTree(ctx, ws.privateGitDir, items, b.inner.mut.DisableNoReplaceObjects)
}

// InspectVerifiedBaseline cryptographically verifies the baseline snapshot recorded
// in Zone 1 when workspaceID was materialized and returns its Zone 1 private bare
// git dir, baseline tree OID, and object format ("sha1" or "sha256").
func (b *GitBundleStore) InspectVerifiedBaseline(ctx context.Context, workspaceID string) (privateGitDir, baseTreeOID, objectFormat string, err error) {
	if b == nil || b.inner == nil {
		return "", "", "", fmt.Errorf("%w: bundle store is not initialized", ErrInvalidRequest)
	}
	return b.inner.InspectVerifiedBaseline(ctx, workspaceID)
}
