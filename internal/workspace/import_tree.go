package workspace

import (
	"context"
	"fmt"
	"path"
	"strings"
)

// ValidatedTreeEntry is a git tree entry that has passed Zone 1 restore validation
// (safe repo-relative path, no .git internal paths at any depth, allowed git mode,
// and safe symlink target).
type ValidatedTreeEntry struct {
	Mode string
	Kind string
	OID  string
	Path string
}

// ValidateGitTreeForImport validates every entry in ref's git tree using the same
// rules as workspace restore / Materialize: no .git at any depth (including case,
// NTFS, and HFS+ variants), no absolute paths, no ".." traversal, no backslashes or
// NUL bytes, no unsupported modes, no symlink escaping or symlink-dir shadowing.
func ValidateGitTreeForImport(ctx context.Context, repoPath, ref string) ([]ValidatedTreeEntry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := validateGitTreeBeforeCheckout(ctx, repoPath, ref, false)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(raw))
	symlinkPaths := make(map[string]bool)
	for _, ent := range raw {
		if seen[ent.path] {
			return nil, fmt.Errorf("%w: duplicate tree path %q in ref %q", ErrUnsafeRestore, ent.path, ref)
		}
		seen[ent.path] = true
		if ent.mode == "120000" {
			symlinkPaths[ent.path] = true
		}
	}
	// Reject any entry whose parent directory component is itself a symlink in the tree.
	for _, ent := range raw {
		dir := path.Dir(ent.path)
		for dir != "." && dir != "" && dir != "/" {
			if symlinkPaths[dir] {
				return nil, fmt.Errorf("%w: path %q traverses symlink parent %q in ref %q", ErrUnsafeRestore, ent.path, dir, ref)
			}
			next := path.Dir(dir)
			if next == dir {
				break
			}
			dir = next
		}
	}
	out := make([]ValidatedTreeEntry, len(raw))
	for i, ent := range raw {
		out[i] = ValidatedTreeEntry{
			Mode: ent.mode,
			Kind: ent.kind,
			OID:  ent.oid,
			Path: ent.path,
		}
	}
	return out, nil
}

// MaterializeValidatedTreeForImport writes validated git tree entries into worktreePath
// through os.OpenRoot using `git cat-file --batch`, bypassing `git checkout` filters.
func MaterializeValidatedTreeForImport(ctx context.Context, repoPath, worktreePath string, entries []ValidatedTreeEntry) error {
	if ctx == nil {
		ctx = context.Background()
	}
	raw := make([]treeCheckoutEntry, len(entries))
	for i, ent := range entries {
		raw[i] = treeCheckoutEntry{
			mode: ent.Mode,
			kind: ent.Kind,
			oid:  ent.OID,
			path: ent.Path,
		}
	}
	return materializeValidatedTree(ctx, repoPath, worktreePath, raw, false)
}

// InspectBundleHeader validates a git bundle header and returns its declared object format
// ("sha1" or "sha256") and confirms it has no thin-bundle prerequisites.
func InspectBundleHeader(bundleBytes []byte) (string, error) {
	format, err := inspectBundleObjectFormat(bundleBytes)
	if err != nil {
		return "", err
	}
	if err := verifyBundleHasNoPrerequisites(bundleBytes); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafeRestore, err)
	}
	return format, nil
}

// GitInitObjectFormatArgs returns the extra `git init` flag needed for objectFormat.
func GitInitObjectFormatArgs(objectFormat string) ([]string, error) {
	return gitInitObjectFormatArgs(strings.TrimSpace(objectFormat))
}
