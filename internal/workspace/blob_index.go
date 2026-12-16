package workspace

import (
	"bytes"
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

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	maxPathsPerDownloadChunk     = 256
	maxPathBytesPerDownloadChunk = 24 * 1024
)

type persistedWorkspaceBlobIndex struct {
	WorkspaceID  string              `json:"workspace_id"`
	ObjectFormat string              `json:"object_format"`
	Blobs        map[string]string   `json:"blobs,omitempty"`
	GitInternals map[string][]string `json:"git_internals,omitempty"`
}

func (b *GitBundleStore) blobIndexPath(wsID string) string {
	parent := strings.TrimSpace(b.cfg.PrivateStoreDir)
	wsID = strings.TrimSpace(wsID)
	if parent == "" || wsID == "" || strings.ContainsAny(wsID, "/\\:\x00") || wsID == "." || wsID == ".." {
		return ""
	}
	return filepath.Join(parent, wsID+".blobs.json")
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// recordVerifiedBlob inserts contentSHA256 -> gitBlobOID into wsID's per-workspace
// index strictly from raw bytes hashed on the Zone 1 host. Never accepts a sandbox-provided digest.
func (b *GitBundleStore) recordVerifiedBlob(wsID string, rawBytes []byte, gitBlobOID string) bool {
	oid := strings.ToLower(strings.TrimSpace(gitBlobOID))
	if wsID == "" || oid == "" {
		return false
	}
	sum := sha256.Sum256(rawBytes)
	contentSHA := hex.EncodeToString(sum[:])

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.blobIndexes == nil {
		b.blobIndexes = make(map[string]map[string]string)
	}
	idx := b.blobIndexes[wsID]
	if idx == nil {
		idx = make(map[string]string)
		b.blobIndexes[wsID] = idx
	}
	if prev, ok := idx[contentSHA]; ok && prev == oid {
		return false
	}
	idx[contentSHA] = oid
	return true
}

// recordVerifiedGitInternal records a host-hashed .git/ internal file digest strictly for wsID.
func (b *GitBundleStore) recordVerifiedGitInternal(wsID, logicalPath string, rawBytes []byte) bool {
	if wsID == "" || logicalPath == "" {
		return false
	}
	sum := sha256.Sum256(rawBytes)
	contentSHA := hex.EncodeToString(sum[:])

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.gitInternalDigests == nil {
		b.gitInternalDigests = make(map[string]map[string]map[string]bool)
	}
	byPath := b.gitInternalDigests[wsID]
	if byPath == nil {
		byPath = make(map[string]map[string]bool)
		b.gitInternalDigests[wsID] = byPath
	}
	set := byPath[logicalPath]
	if set == nil {
		set = make(map[string]bool)
		byPath[logicalPath] = set
	}
	if set[contentSHA] {
		return false
	}
	set[contentSHA] = true
	return true
}

func (b *GitBundleStore) lookupVerifiedBlob(wsID, contentSHA string) (string, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	idx := b.blobIndexes[wsID]
	if len(idx) == 0 {
		return "", false
	}
	oid, ok := idx[contentSHA]
	return oid, ok
}

func (b *GitBundleStore) hasVerifiedGitInternal(wsID, logicalPath, contentSHA string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	byPath := b.gitInternalDigests[wsID]
	if len(byPath) == 0 {
		return false
	}
	return byPath[logicalPath][contentSHA]
}

func (b *GitBundleStore) saveWorkspaceBlobIndex(wsID, objectFormat string) error {
	bp := b.blobIndexPath(wsID)
	if bp == "" {
		return nil
	}
	b.mu.RLock()
	blobsCopy := make(map[string]string, len(b.blobIndexes[wsID]))
	for k, v := range b.blobIndexes[wsID] {
		blobsCopy[k] = v
	}
	var gitCopy map[string][]string
	if byPath := b.gitInternalDigests[wsID]; len(byPath) > 0 {
		gitCopy = make(map[string][]string, len(byPath))
		for p, set := range byPath {
			digests := make([]string, 0, len(set))
			for d := range set {
				digests = append(digests, d)
			}
			sort.Strings(digests)
			gitCopy[p] = digests
		}
	}
	b.mu.RUnlock()

	payload := persistedWorkspaceBlobIndex{
		WorkspaceID:  wsID,
		ObjectFormat: objectFormat,
		Blobs:        blobsCopy,
		GitInternals: gitCopy,
	}
	if err := os.MkdirAll(filepath.Dir(bp), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	tmpPath := bp + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, bp)
}

func (b *GitBundleStore) loadWorkspaceBlobIndex(wsID, objectFormat string) {
	bp := b.blobIndexPath(wsID)
	if bp == "" {
		return
	}
	raw, err := os.ReadFile(bp)
	if err != nil {
		return
	}
	var p persistedWorkspaceBlobIndex
	if err := json.Unmarshal(raw, &p); err != nil {
		return
	}
	if p.WorkspaceID != wsID || (p.ObjectFormat != "" && p.ObjectFormat != objectFormat) {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.blobIndexes == nil {
		b.blobIndexes = make(map[string]map[string]string)
	}
	if len(p.Blobs) > 0 {
		idx := b.blobIndexes[wsID]
		if idx == nil {
			idx = make(map[string]string, len(p.Blobs))
			b.blobIndexes[wsID] = idx
		}
		for sha, oid := range p.Blobs {
			sha = strings.ToLower(strings.TrimSpace(sha))
			oid = strings.ToLower(strings.TrimSpace(oid))
			if isValidSHA256Hex(sha) && isValidHexOID(oid, objectFormat) {
				idx[sha] = oid
			}
		}
	}
	if len(p.GitInternals) > 0 {
		if b.gitInternalDigests == nil {
			b.gitInternalDigests = make(map[string]map[string]map[string]bool)
		}
		byPath := b.gitInternalDigests[wsID]
		if byPath == nil {
			byPath = make(map[string]map[string]bool, len(p.GitInternals))
			b.gitInternalDigests[wsID] = byPath
		}
		for lp, digests := range p.GitInternals {
			set := byPath[lp]
			if set == nil {
				set = make(map[string]bool, len(digests))
				byPath[lp] = set
			}
			for _, d := range digests {
				d = strings.ToLower(strings.TrimSpace(d))
				if isValidSHA256Hex(d) {
					set[d] = true
				}
			}
		}
	}
}

// seedBlobIndexFromShadowTree hashes every regular file in Zone 1's verified baseline
// shadow checkout on the host and records contentSHA256 -> gitBlobOID in ws.id's
// per-workspace index. This strictly uses host-read Zone 1 bytes (Amendment A2).
func (b *GitBundleStore) seedBlobIndexFromShadowTree(ctx context.Context, ws *workspaceRecord, treeOID string) {
	if ws == nil || strings.TrimSpace(ws.privateGitDir) == "" || strings.TrimSpace(treeOID) == "" {
		return
	}
	lsOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "ls-tree", "-r", "-z", treeOID)
	if err != nil {
		return
	}
	seenOIDs := make(map[string]bool)
	var blobOIDs []string
	for _, rec := range bytes.Split(lsOut, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		fields := strings.Fields(string(rec[:tab]))
		if len(fields) < 3 {
			continue
		}
		mode, kind, oid := fields[0], fields[1], strings.ToLower(strings.TrimSpace(fields[2]))
		if kind != "blob" || mode == "120000" {
			continue
		}
		if !seenOIDs[oid] && isValidHexOID(oid, ws.objectFormat) {
			seenOIDs[oid] = true
			blobOIDs = append(blobOIDs, oid)
		}
	}
	if len(blobOIDs) == 0 {
		return
	}
	// Hash each unique verified blob directly from ws.privateGitDir via a single git cat-file --batch.
	var stdinBuf bytes.Buffer
	for _, oid := range blobOIDs {
		stdinBuf.WriteString(oid)
		stdinBuf.WriteByte('\n')
	}
	batchOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, stdinBuf.Bytes(), "cat-file", "--batch")
	if err != nil {
		return
	}
	pos := 0
	dirty := false
	for _, oid := range blobOIDs {
		nl := bytes.IndexByte(batchOut[pos:], '\n')
		if nl < 0 {
			break
		}
		hdr := strings.Fields(string(batchOut[pos : pos+nl]))
		pos += nl + 1
		if len(hdr) != 3 || hdr[1] != "blob" {
			break
		}
		var sz int
		if _, serr := fmt.Sscanf(hdr[2], "%d", &sz); serr != nil || sz < 0 || pos+sz+1 > len(batchOut) {
			break
		}
		raw := batchOut[pos : pos+sz]
		pos += sz + 1 // skip trailing newline
		if b.recordVerifiedBlob(ws.id, raw, oid) {
			dirty = true
		}
	}
	if dirty && b.persistsSnapshots() {
		_ = b.saveWorkspaceBlobIndex(ws.id, ws.objectFormat)
	}
}

// verifyObjectsExistInStore runs one `git cat-file --batch-check` in privateGitDir and
// returns a map of oid -> objecttype for every requested OID that exists in the store.
func verifyObjectsExistInStore(ctx context.Context, privateGitDir string, oids []string) (map[string]string, error) {
	if len(oids) == 0 {
		return map[string]string{}, nil
	}
	seen := make(map[string]bool, len(oids))
	var stdinBuf bytes.Buffer
	for _, oid := range oids {
		norm := strings.ToLower(strings.TrimSpace(oid))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		stdinBuf.WriteString(norm)
		stdinBuf.WriteByte('\n')
	}
	if stdinBuf.Len() == 0 {
		return map[string]string{}, nil
	}
	out, err := runGit(ctx, "", []string{"GIT_DIR=" + privateGitDir}, stdinBuf.Bytes(),
		"cat-file", "--batch-check=%(objectname) %(objecttype)")
	if err != nil {
		return nil, err
	}
	present := make(map[string]string, len(seen))
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		switch fields[1] {
		case "blob", "commit", "tree", "tag":
			present[strings.ToLower(fields[0])] = fields[1]
		}
	}
	return present, nil
}

func chunkRemotePaths(paths []string) [][]string {
	if len(paths) == 0 {
		return nil
	}
	var chunks [][]string
	var cur []string
	curBytes := 0
	for _, p := range paths {
		if len(cur) > 0 && (len(cur) >= maxPathsPerDownloadChunk || curBytes+len(p)+4 > maxPathBytesPerDownloadChunk) {
			chunks = append(chunks, cur)
			cur = nil
			curBytes = 0
		}
		cur = append(cur, p)
		curBytes += len(p) + 4
	}
	if len(cur) > 0 {
		chunks = append(chunks, cur)
	}
	return chunks
}

// captureRemoteTreeIncremental performs the capability-gated two-phase snapshot capture
// (Amendments A1 & A2):
//  1. When the executor supports fs.manifest, walk the remote workspace returning metadata
//     and SHA-256 digests only (0 file payload bytes).
//  2. Diff regular workspace files against this workspace's host-verified contentSHA256 -> gitBlobOID
//     index AND verify every hit's blob OID actually exists in ws.privateGitDir.
//  3. Call fs.download(paths) ONLY for missing/unknown workspace files and changed .git/ internals.
//     Hash all downloaded bytes strictly on the Zone 1 host before indexing.
//  4. Always reconstruct the full Zone 1 git tree OID with writeIndexItemsToTree.
//  5. On unsupported driver, manifest truncation, or Phase 1->2 race (file vanished/type changed),
//     fall back cleanly to full downloadAndHashRemote (never a partial snapshot).
func (b *GitBundleStore) captureRemoteTreeIncremental(
	ctx context.Context,
	ws *workspaceRecord,
	ex executor.WorkspaceExecutor,
	remoteWorkDir string,
) (capturedTree, *gitInternalsInventory, error) {
	if err := checkGitWorkspaceSupported(ex); err != nil {
		return capturedTree{}, nil, err
	}
	mex, ok := ex.(executor.ManifestExecutor)
	if !ok || !mex.SupportsManifest() {
		return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
	}

	var paths []string
	if remoteWorkDir != "" && remoteWorkDir != "." {
		paths = []string{remoteWorkDir}
	}

	maxEntries := b.cfg.MaxManifestEntries
	if maxEntries <= 0 {
		maxEntries = defaultMaxManifestEntries
	}
	mResp, merr := mex.Manifest(ctx, executor.ManifestReq{
		Paths:               paths,
		IncludeGitInternals: true,
		IgnoreDirs:          driverIgnoreDirs(ws.ignoreInternalDirs),
		MaxEntries:          maxEntries,
	})
	if merr != nil {
		// Fall back cleanly to full download when fs.manifest is unsupported OR exceeded
		// the driver's manifest frame/entry budget (ErrLimitExceeded), while continuing
		// to propagate hard security/transport/cancellation errors directly.
		if errors.Is(merr, executor.ErrNotSupported) ||
			errors.Is(merr, sandboxdriver.ErrNotSupported) ||
			errors.Is(merr, sandboxdriver.ErrLimitExceeded) {
			return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
		}
		return capturedTree{}, nil, fmt.Errorf("remote workspace manifest: %w", merr)
	}
	if mResp.Truncated {
		return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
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

	entries := make([]executor.ManifestEntry, len(mResp.Entries))
	copy(entries, mResp.Entries)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	prefix := ""
	if remoteWorkDir != "" && remoteWorkDir != "." {
		prefix = remoteWorkDir + "/"
	}

	type pendingFile struct {
		remotePath string
		normRel    string
		gitMode    string
		claimedSHA string
		candOID    string
	}
	type pendingGitFile struct {
		remotePath  string
		logicalPath string
		key         string
		mode        fs.FileMode
		claimedSHA  string
	}

	var items []indexItem
	var pendingFiles []pendingFile
	var candidateOIDs []string
	var missingGitFiles []pendingGitFile
	seenTreePaths := make(map[string]bool, len(entries))
	seenGitKeys := make(map[string]bool)
	var totalDeclaredBytes int64

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return capturedTree{}, nil, err
		}
		if e.Size < 0 {
			return capturedTree{}, nil, fmt.Errorf("%w: negative manifest size for %q", ErrUnsafeRestore, e.Path)
		}
		totalDeclaredBytes += e.Size
		if e.Kind == "symlink" && e.Size == 0 {
			totalDeclaredBytes += int64(len(e.SymlinkTarget))
		}
		if b.cfg.MaxDownloadBytes > 0 && totalDeclaredBytes > b.cfg.MaxDownloadBytes {
			return capturedTree{}, nil, fmt.Errorf("remote workspace payload (%d bytes) exceeds max_download_bytes %d (fail-closed)",
				totalDeclaredBytes, b.cfg.MaxDownloadBytes)
		}

		rawPath := e.Path
		if strings.ContainsRune(rawPath, 0) {
			return capturedTree{}, nil, fmt.Errorf("%w: remote entry path contains NUL byte", ErrUnsafeRestore)
		}
		remotePath := rawPath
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

		// 1. Protected `.git` entry and `.git/...` internals inventory.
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
				claimed := strings.ToLower(strings.TrimSpace(e.SHA256))
				if isValidSHA256Hex(claimed) && b.hasVerifiedGitInternal(ws.id, rawPath, claimed) {
					ge.SHA256 = claimed
				} else {
					missingGitFiles = append(missingGitFiles, pendingGitFile{
						remotePath:  remotePath,
						logicalPath: rawPath,
						key:         key,
						mode:        ge.Mode,
						claimedSHA:  claimed,
					})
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

		gitMode := "100644"
		if fs.FileMode(e.Mode).Perm()&0o111 != 0 {
			gitMode = "100755"
		}
		claimed := strings.ToLower(strings.TrimSpace(e.SHA256))
		candOID := ""
		if isValidSHA256Hex(claimed) {
			if oid, found := b.lookupVerifiedBlob(ws.id, claimed); found {
				candOID = oid
				candidateOIDs = append(candidateOIDs, oid)
			}
		}
		pendingFiles = append(pendingFiles, pendingFile{
			remotePath: remotePath,
			normRel:    normRel,
			gitMode:    gitMode,
			claimedSHA: claimed,
			candOID:    candOID,
		})
	}

	// Verify every candidate index hit actually exists as a blob in ws.privateGitDir (Amendment A2).
	verifiedOIDs, verr := verifyObjectsExistInStore(ctx, ws.privateGitDir, candidateOIDs)
	if verr != nil {
		return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
	}

	missingFileByRemote := make(map[string]pendingFile)
	var missingPaths []string
	for _, pf := range pendingFiles {
		if pf.candOID != "" && verifiedOIDs[pf.candOID] == "blob" {
			out.files[pf.normRel] = true
			out.allTreePaths = append(out.allTreePaths, pf.normRel)
			items = append(items, indexItem{mode: pf.gitMode, oid: pf.candOID, rel: pf.normRel})
			continue
		}
		missingFileByRemote[pf.remotePath] = pf
		missingPaths = append(missingPaths, pf.remotePath)
	}

	missingGitByRemote := make(map[string]pendingGitFile, len(missingGitFiles))
	for _, mg := range missingGitFiles {
		missingGitByRemote[mg.remotePath] = mg
		missingPaths = append(missingPaths, mg.remotePath)
	}

	// Phase 2: selectively download ONLY missing workspace files and changed .git/ internals.
	// When len(missingPaths) == 0, ZERO fs.download RPCs and ZERO object bytes are transferred!
	indexDirty := false
	if len(missingPaths) > 0 {
		var downloadedBytes int64
		gotRemote := make(map[string]bool, len(missingPaths))
		for _, chunk := range chunkRemotePaths(missingPaths) {
			remBudget := b.cfg.MaxDownloadBytes - downloadedBytes
			if b.cfg.MaxDownloadBytes > 0 && remBudget <= 0 {
				return capturedTree{}, nil, fmt.Errorf("remote workspace selective download exceeds max_download_bytes %d (fail-closed)", b.cfg.MaxDownloadBytes)
			}
			dlResp, derr := ex.Download(ctx, executor.DownloadReq{
				Paths:               chunk,
				AsGitBundle:         false,
				IncludeGitInternals: false,
				IgnoreDirs:          driverIgnoreDirs(ws.ignoreInternalDirs),
				MaxBytes:            remBudget,
			})
			if derr != nil {
				// File may have vanished or changed between manifest and download -> fall back cleanly to full download.
				if errors.Is(derr, sandboxdriver.ErrNotFound) {
					return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
				}
				return capturedTree{}, nil, fmt.Errorf("remote workspace selective download: %w", derr)
			}
			if dlResp.Truncated {
				return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
			}

			for _, de := range dlResp.Entries {
				downloadedBytes += int64(len(de.Data)) + int64(len(de.SymlinkTarget))
				if b.cfg.MaxDownloadBytes > 0 && downloadedBytes > b.cfg.MaxDownloadBytes {
					return capturedTree{}, nil, fmt.Errorf("remote workspace selective download payload (%d bytes) exceeds max_download_bytes %d (fail-closed)",
						downloadedBytes, b.cfg.MaxDownloadBytes)
				}
				if pf, isWS := missingFileByRemote[de.Path]; isWS {
					if de.Kind != "file" {
						// File changed kind between manifest and download -> fall back to full atomic download.
						return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
					}
					sum := sha256.Sum256(de.Data)
					hostSHA := hex.EncodeToString(sum[:])
					if pf.claimedSHA != "" && !strings.EqualFold(hostSHA, pf.claimedSHA) {
						// File contents changed between Phase 1 manifest and Phase 2 download -> fall back to full download.
						return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
					}
					oid, berr := writeLooseGitBlob(ws.privateGitDir, ws.objectFormat, de.Data)
					if berr != nil {
						return capturedTree{}, nil, fmt.Errorf("hash remote file %q: %w", pf.normRel, berr)
					}
					if b.recordVerifiedBlob(ws.id, de.Data, oid) {
						indexDirty = true
					}
					gitMode := "100644"
					if fs.FileMode(de.Mode).Perm()&0o111 != 0 {
						gitMode = "100755"
					}
					out.files[pf.normRel] = true
					out.allTreePaths = append(out.allTreePaths, pf.normRel)
					items = append(items, indexItem{mode: gitMode, oid: oid, rel: pf.normRel})
					gotRemote[de.Path] = true
					continue
				}
				if mg, isGit := missingGitByRemote[de.Path]; isGit {
					if de.Kind != "file" {
						return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
					}
					sum := sha256.Sum256(de.Data)
					hostSHA := hex.EncodeToString(sum[:])
					if mg.claimedSHA != "" && !strings.EqualFold(hostSHA, mg.claimedSHA) {
						return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
					}
					if b.recordVerifiedGitInternal(ws.id, mg.logicalPath, de.Data) {
						indexDirty = true
					}
					ge := gitInv.Entries[mg.key]
					ge.Mode = fs.FileMode(de.Mode).Perm()
					ge.SHA256 = hostSHA
					gitInv.Entries[mg.key] = ge
					gotRemote[de.Path] = true
				}
			}
		}
		// If any requested missing path was omitted by the driver, fail closed via full download fallback.
		if len(gotRemote) != len(missingPaths) {
			return b.downloadAndHashRemote(ctx, ws, ex, remoteWorkDir)
		}
	}

	if !ws.allowAbsentRemoteGitDir {
		for _, reqKey := range []string{"remote:.git", "remote:.git/HEAD", "remote:.git/config"} {
			if _, ok := gitInv.Entries[reqKey]; !ok {
				return capturedTree{}, nil, fmt.Errorf("%w: remote workspace snapshot missing required %s internal entry", ErrUnsafeRestore, strings.TrimPrefix(reqKey, "remote:"))
			}
		}
	}

	sort.Strings(out.allTreePaths)
	sort.Slice(items, func(i, j int) bool {
		return items[i].rel < items[j].rel
	})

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
