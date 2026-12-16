package workspace

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// PruneSnapshotsReq configures snapshot retention for one workspace.
type PruneSnapshotsReq struct {
	WorkspaceID string
	// Retain is the number of newest snapshots to keep (must be >= 1).
	Retain int
	// Protect lists snapshot IDs referenced outside the workspace store (environment
	// last_snapshot_id, turn checkpoints, rewind records). They are never pruned.
	Protect []string
}

// PruneSnapshotsResult reports the outcome of a retention pass.
type PruneSnapshotsResult struct {
	Pruned []string
	Kept   int
}

func (s *GitWorktreeStore) markSnapshotPinned(snapshotID string) {
	snapshotID = strings.TrimSpace(snapshotID)
	if snapshotID == "" {
		return
	}
	s.mu.Lock()
	rec, ok := s.snapshots[snapshotID]
	changed := ok && !rec.pinned
	if changed {
		rec.pinned = true
	}
	wsID := ""
	if ok {
		wsID = rec.meta.WorkspaceID
	}
	s.mu.Unlock()
	if changed && s.persistsSnapshots() {
		_ = s.saveWorkspaceManifest(wsID)
	}
}

// PruneSnapshots drops the metadata and pin refs of old snapshots beyond the newest
// req.Retain. The workspace base snapshot, the latest snapshot, snapshots used as export
// candidates, and every ID in req.Protect are always kept. Git objects are not garbage
// collected, so retained snapshots remain fully readable.
func (s *GitWorktreeStore) PruneSnapshots(ctx context.Context, req PruneSnapshotsReq) (PruneSnapshotsResult, error) {
	res, _, err := s.pruneSnapshots(ctx, req)
	return res, err
}

func (s *GitWorktreeStore) pruneSnapshots(ctx context.Context, req PruneSnapshotsReq) (PruneSnapshotsResult, *workspaceRecord, error) {
	if req.Retain < 1 {
		return PruneSnapshotsResult{}, nil, fmt.Errorf("%w: retain must be >= 1", ErrInvalidRequest)
	}
	ws, err := s.getWorkspace(req.WorkspaceID)
	if err != nil {
		return PruneSnapshotsResult{}, nil, err
	}

	// exportMu serializes pruning against export/pin ref mutations on this workspace.
	ws.exportMu.Lock()
	defer ws.exportMu.Unlock()

	protect := make(map[string]bool, len(req.Protect)+2)
	for _, id := range req.Protect {
		if id = strings.TrimSpace(id); id != "" {
			protect[id] = true
		}
	}

	type item struct {
		id string
		at int64
	}
	s.mu.Lock()
	protect[ws.baseSnapshotID] = true
	protect[ws.latestSnapshotID] = true
	var all []item
	for id, rec := range s.snapshots {
		if rec.meta.WorkspaceID != ws.id {
			continue
		}
		if rec.pinned {
			protect[id] = true
		}
		all = append(all, item{id: id, at: rec.meta.CreatedAt.UnixNano()})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].at != all[j].at {
			return all[i].at > all[j].at
		}
		return all[i].id > all[j].id
	})
	var drop []string
	for i, it := range all {
		if i < req.Retain || protect[it.id] {
			continue
		}
		drop = append(drop, it.id)
	}
	for _, id := range drop {
		delete(s.snapshots, id)
	}
	s.mu.Unlock()

	for _, id := range drop {
		_, _ = s.runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "update-ref", "-d", snapshotRefName(id))
	}
	if len(drop) > 0 && s.persistsSnapshots() {
		if merr := s.saveWorkspaceManifest(ws.id); merr != nil {
			return PruneSnapshotsResult{Pruned: drop, Kept: len(all) - len(drop)}, ws, fmt.Errorf("persist manifest after snapshot prune: %w", merr)
		}
	}
	sort.Strings(drop)
	return PruneSnapshotsResult{Pruned: drop, Kept: len(all) - len(drop)}, ws, nil
}

// PruneSnapshots applies snapshot retention to a remote workspace: it prunes the Zone 1
// snapshot records and refs, then drops git-history metadata and bundle files that belonged
// to the pruned snapshots.
func (b *GitBundleStore) PruneSnapshots(ctx context.Context, req PruneSnapshotsReq) (PruneSnapshotsResult, error) {
	wsID := strings.TrimSpace(req.WorkspaceID)
	if err := b.ensureLoaded(wsID); err != nil {
		return PruneSnapshotsResult{}, err
	}
	lock := b.workspaceLock(wsID)
	lock.Lock()
	defer lock.Unlock()

	res, ws, err := b.inner.pruneSnapshots(ctx, req)
	if ws == nil {
		return res, err
	}
	if len(res.Pruned) > 0 {
		b.mu.Lock()
		var bundles []string
		for _, id := range res.Pruned {
			if h := b.snapHistory[id]; h != nil && h.BundleFile != "" {
				bundles = append(bundles, h.BundleFile)
			}
			delete(b.snapHistory, id)
		}
		b.mu.Unlock()
		for _, f := range bundles {
			if filepath.Base(f) == f {
				_ = os.Remove(filepath.Join(ws.privateGitDir, f))
			}
		}
		if b.persistsSnapshots() {
			rwd := "."
			b.mu.RLock()
			if rws, ok := b.remotes[ws.id]; ok && rws != nil && rws.remoteWorkDir != "" {
				rwd = rws.remoteWorkDir
			}
			b.mu.RUnlock()
			if merr := b.saveWorkspaceManifest(wsID, rwd); merr != nil && err == nil {
				err = merr
			}
		}
	}
	return res, err
}
