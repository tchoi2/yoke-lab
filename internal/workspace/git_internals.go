package workspace

import (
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
	"syscall"
)

// gitInternalEntry records the cryptographic content digest, mode, and symlink target
// of one protected entry inside `.git/` (regular repo or linked worktree gitdir/commondir).
type gitInternalEntry struct {
	LogicalPath   string      // canonical reported path, e.g. ".git/hooks/pre-commit"
	Kind          string      // "file" | "dir" | "symlink" | "other"
	Mode          fs.FileMode // permission bits (0777)
	SHA256        string      // hex SHA-256 for Kind == "file"
	SymlinkTarget string      // os.Readlink target for Kind == "symlink"
}

// gitInternalsInventory captures a point-in-time inventory of all protected `.git/`
// internals across the workspace's `.git` entry, its worktree gitdir, and its common gitdir.
type gitInternalsInventory struct {
	WorktreeGitDir string
	CommonGitDir   string
	Entries        map[string]gitInternalEntry
	Digest         string
}

// resolveGitDirs inspects `<worktreePath>/.git` without following symlinks and resolves
// both the worktree gitdir and the common gitdir.
func resolveGitDirs(worktreePath string, rejectSymlinkDotGit bool) (gitDir, commonDir string, err error) {
	dotGit := filepath.Join(worktreePath, ".git")
	info, err := os.Lstat(dotGit)
	if err != nil {
		return "", "", fmt.Errorf("stat .git: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if rejectSymlinkDotGit {
			return "", "", fmt.Errorf("%w: .git must not be a symlink", ErrUnsafeRestore)
		}
		return "", "", fmt.Errorf("unsafe .git symlink")
	}
	if info.IsDir() {
		abs, aerr := filepath.Abs(dotGit)
		if aerr != nil {
			return "", "", aerr
		}
		clean := filepath.Clean(abs)
		return clean, clean, nil
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("%w: .git has unsupported file mode %v", ErrUnsafeRestore, info.Mode())
	}

	raw, err := os.ReadFile(dotGit)
	if err != nil {
		return "", "", fmt.Errorf("read .git file: %w", err)
	}
	gitDir, err = parseGitDirPointer(worktreePath, string(raw))
	if err != nil {
		return "", "", err
	}
	commonDir, err = resolveCommonGitDir(gitDir)
	if err != nil {
		return "", "", err
	}
	return gitDir, commonDir, nil
}

func parseGitDirPointer(baseDir, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	const prefix = "gitdir:"
	if !strings.HasPrefix(strings.ToLower(trimmed), prefix) {
		return "", fmt.Errorf("invalid .git file: missing gitdir pointer")
	}
	target := strings.TrimSpace(trimmed[len(prefix):])
	if target == "" || strings.ContainsRune(target, 0) {
		return "", fmt.Errorf("invalid .git file: empty or malformed gitdir target")
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(baseDir, target)
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func resolveCommonGitDir(gitDir string) (string, error) {
	commondirFile := filepath.Join(gitDir, "commondir")
	raw, err := os.ReadFile(commondirFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return gitDir, nil
		}
		return "", fmt.Errorf("read commondir: %w", err)
	}
	rel := strings.TrimSpace(string(raw))
	if rel == "" || strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("invalid commondir file in %s", gitDir)
	}
	target := rel
	if !filepath.IsAbs(target) {
		target = filepath.Join(gitDir, target)
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// captureGitInternals records the cryptographic inventory of `.git` internals across
// `<worktreePath>/.git`, baselineGitDir, baselineCommonDir, and any currently-pointed gitdir.
// Any non-ErrNotExist error fails closed immediately.
func captureGitInternals(worktreePath, baselineGitDir, baselineCommonDir string) (*gitInternalsInventory, error) {
	inv := &gitInternalsInventory{
		WorktreeGitDir: baselineGitDir,
		CommonGitDir:   baselineCommonDir,
		Entries:        make(map[string]gitInternalEntry),
	}

	// 1. Inspect <worktreePath>/.git itself (regular dir vs worktree pointer file vs tampered symlink).
	dotGit := filepath.Join(worktreePath, ".git")
	dotEntry, exists, err := inspectSingleInternal(dotGit, ".git")
	if err != nil {
		return nil, fmt.Errorf("inspect .git: %w", err)
	}
	if exists {
		inv.Entries["dotgit:.git"] = dotEntry
	}

	// Build list of scoped gitdirs to inspect. In a normal repo baselineGitDir == baselineCommonDir.
	// In a linked worktree, baselineGitDir is <repo>/.git/worktrees/<name> and baselineCommonDir is <repo>/.git.
	type scopedDir struct {
		scope string
		dir   string
	}
	var dirs []scopedDir
	seenDir := make(map[string]bool)
	addDir := func(scope, d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		clean := filepath.Clean(d)
		if seenDir[clean] {
			return
		}
		seenDir[clean] = true
		dirs = append(dirs, scopedDir{scope: scope, dir: clean})
	}
	addDir("worktree", baselineGitDir)
	addDir("common", baselineCommonDir)

	// If <worktreePath>/.git is a directory or points to a new gitdir (e.g. attacker swapped .git),
	// inspect that too so any tampering there is caught immediately.
	if exists && dotEntry.Kind == "dir" {
		if abs, aerr := filepath.Abs(dotGit); aerr == nil {
			addDir("local", abs)
		}
	} else if exists && dotEntry.Kind == "file" {
		if raw, rerr := os.ReadFile(dotGit); rerr == nil {
			if curGitDir, perr := parseGitDirPointer(worktreePath, string(raw)); perr == nil {
				addDir("current", curGitDir)
				if curCommon, cerr := resolveCommonGitDir(curGitDir); cerr == nil {
					addDir("current_common", curCommon)
				}
			}
		}
	}

	fixedTargets := []string{
		"HEAD",
		"packed-refs",
		"shallow",
		"config",
		"config.worktree",
		"commondir",
		"gitdir",
		"objects",
		"objects/info",
		"objects/info/alternates",
		"objects/info/http-alternates",
		"worktrees",
	}
	recursiveSubdirs := []string{
		"hooks",
		"info",
		"refs",
		"reftable",
		"modules",
	}

	for _, sd := range dirs {
		// Verify the gitdir root itself is readable/accessible and record its Lstat entry
		// so replacing a linked gitdir with a symlink is caught fail-closed.
		rootEnt, rootExists, rerr := inspectSingleInternal(sd.dir, ".git")
		if rerr != nil {
			return nil, fmt.Errorf("stat gitdir %q: %w", sd.dir, rerr)
		}
		if !rootExists {
			return nil, fmt.Errorf("stat gitdir %q: %w", sd.dir, os.ErrNotExist)
		}
		inv.Entries[sd.scope+":.git-root"] = rootEnt

		for _, rel := range fixedTargets {
			full := filepath.Join(sd.dir, filepath.FromSlash(rel))
			logical := path.Join(".git", rel)
			ent, ok, ierr := inspectSingleInternal(full, logical)
			if ierr != nil {
				return nil, fmt.Errorf("inspect %s: %w", logical, ierr)
			}
			if ok {
				inv.Entries[sd.scope+":"+logical] = ent
			}
		}

		// Inspect hooks/, info/, refs/, reftable/, and modules/ directory entries and every
		// descendant recursively without following symlinks, so swapping any dir for a symlink
		// or planting hooks, sparse-checkout rules, refs/replace entries, or symrefs is caught.
		for _, sub := range recursiveSubdirs {
			subRoot := filepath.Join(sd.dir, sub)
			logicalPrefix := path.Join(".git", sub)
			subEnt, subExists, serr := inspectSingleInternal(subRoot, logicalPrefix)
			if serr != nil {
				return nil, fmt.Errorf("inspect %s: %w", logicalPrefix, serr)
			}
			if subExists {
				inv.Entries[sd.scope+":"+logicalPrefix] = subEnt
				if subEnt.Kind == "dir" {
					if werr := walkGitSubdir(subRoot, logicalPrefix, sd.scope, inv.Entries); werr != nil {
						return nil, fmt.Errorf("walk %s: %w", logicalPrefix, werr)
					}
				}
			}
		}
	}

	inv.Digest = digestGitInternals(inv.Entries)
	return inv, nil
}

// captureExportedGitRefEntries inspects targetRef (and any parent directories under refs/)
// immediately after ExportFormatBranch legitimately writes targetRef, returning the exact
// entries that diffGitInternals may accept as legitimately written by ExportFormatBranch.
func captureExportedGitRefEntries(worktreePath, baselineGitDir, baselineCommonDir, targetRef string) (map[string]gitInternalEntry, error) {
	if !strings.HasPrefix(targetRef, "refs/") {
		return nil, nil
	}
	normRef, err := NormalizeRelPath(targetRef)
	if err != nil {
		return nil, err
	}

	type scopedDir struct {
		scope string
		dir   string
	}
	var dirs []scopedDir
	seenDir := make(map[string]bool)
	addDir := func(scope, d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		clean := filepath.Clean(d)
		if seenDir[clean] {
			return
		}
		seenDir[clean] = true
		dirs = append(dirs, scopedDir{scope: scope, dir: clean})
	}
	addDir("worktree", baselineGitDir)
	addDir("common", baselineCommonDir)
	dotGit := filepath.Join(worktreePath, ".git")
	if info, serr := os.Lstat(dotGit); serr == nil && info.IsDir() {
		if abs, aerr := filepath.Abs(dotGit); aerr == nil {
			addDir("local", abs)
		}
	}

	// Collect targetRef and its parent directories up to "refs".
	var rels []string
	for cur := normRef; cur != "" && cur != "."; cur = path.Dir(cur) {
		rels = append(rels, cur)
		if cur == "refs" {
			break
		}
	}
	out := make(map[string]gitInternalEntry)
	for _, sd := range dirs {
		for _, rel := range rels {
			full := filepath.Join(sd.dir, filepath.FromSlash(rel))
			logical := path.Join(".git", rel)
			ent, ok, ierr := inspectSingleInternal(full, logical)
			if ierr != nil {
				return nil, ierr
			}
			if ok {
				out[sd.scope+":"+logical] = ent
			}
		}
	}
	return out, nil
}

func walkGitSubdir(subRoot, logicalPrefix, scope string, out map[string]gitInternalEntry) error {
	return filepath.WalkDir(subRoot, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if full == subRoot {
			return nil
		}
		rel, rerr := filepath.Rel(subRoot, full)
		if rerr != nil {
			return rerr
		}
		logical := path.Join(logicalPrefix, filepath.ToSlash(rel))
		ent, ok, ierr := inspectSingleInternal(full, logical)
		if ierr != nil {
			return ierr
		}
		if ok {
			out[scope+":"+logical] = ent
		}
		return nil
	})
}

func inspectSingleInternal(fullPath, logicalPath string) (gitInternalEntry, bool, error) {
	info, err := os.Lstat(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return gitInternalEntry{}, false, nil
		}
		return gitInternalEntry{}, false, err
	}

	ent := gitInternalEntry{
		LogicalPath: logicalPath,
		Mode:        info.Mode().Perm(),
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		target, rerr := os.Readlink(fullPath)
		if rerr != nil {
			return gitInternalEntry{}, false, rerr
		}
		ent.Kind = "symlink"
		ent.SymlinkTarget = target
	case info.IsDir():
		ent.Kind = "dir"
	case info.Mode().IsRegular():
		f, oerr := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if oerr != nil {
			return gitInternalEntry{}, false, oerr
		}
		fi, serr := f.Stat()
		if serr != nil {
			_ = f.Close()
			return gitInternalEntry{}, false, serr
		}
		if !fi.Mode().IsRegular() || !os.SameFile(info, fi) {
			_ = f.Close()
			return gitInternalEntry{}, false, fmt.Errorf("TOCTOU change detected on %s", logicalPath)
		}
		data, rerr := io.ReadAll(f)
		_ = f.Close()
		if rerr != nil {
			return gitInternalEntry{}, false, rerr
		}
		sum := sha256.Sum256(data)
		ent.Kind = "file"
		ent.SHA256 = hex.EncodeToString(sum[:])
	default:
		ent.Kind = "other"
	}
	return ent, true, nil
}

func digestGitInternals(entries map[string]gitInternalEntry) string {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		e := entries[k]
		_, _ = fmt.Fprintf(h, "%s|%s|%s|%04o|%s|%s\n",
			k, e.LogicalPath, e.Kind, e.Mode, e.SHA256, e.SymlinkTarget)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// diffGitInternals compares base and candidate `.git/` inventories and returns a
// violation with policy="denied_paths" for every addition, deletion, modification,
// mode change, type change, or symlink change. Exact entries recorded in allowedExported
// (legitimately written by ExportFormatBranch) are exempted only when unchanged.
func diffGitInternals(base, cand *gitInternalsInventory, allowedExported map[string]gitInternalEntry) ([]Violation, error) {
	if base == nil || cand == nil {
		return nil, fmt.Errorf("missing .git internals inventory")
	}

	var violations []Violation
	seen := make(map[string]bool)
	add := func(logicalPath, action, target, detail string) {
		key := logicalPath + "|" + action + "|" + target
		if seen[key] {
			return
		}
		seen[key] = true
		violations = append(violations, Violation{
			Path:   logicalPath,
			Policy: "denied_paths",
			Action: action,
			Target: target,
			Detail: detail,
		})
	}

	for key, cEnt := range cand.Entries {
		if allowEnt, ok := allowedExported[key]; ok && allowEnt == cEnt {
			continue
		}
		bEnt, existed := base.Entries[key]
		if !existed {
			action := "add"
			if cEnt.Kind == "symlink" {
				action = "symlink"
			}
			add(cEnt.LogicalPath, action, cEnt.SymlinkTarget, "added protected .git internal")
			continue
		}
		if bEnt.Kind != cEnt.Kind {
			action := "type_change"
			if cEnt.Kind == "symlink" {
				action = "symlink"
			}
			add(cEnt.LogicalPath, action, cEnt.SymlinkTarget, fmt.Sprintf(".git internal type changed %s -> %s", bEnt.Kind, cEnt.Kind))
			continue
		}
		if bEnt.SHA256 != cEnt.SHA256 || bEnt.SymlinkTarget != cEnt.SymlinkTarget {
			action := "modify"
			if cEnt.Kind == "symlink" {
				action = "symlink"
			}
			add(cEnt.LogicalPath, action, cEnt.SymlinkTarget, "modified protected .git internal")
			continue
		}
		if bEnt.Mode != cEnt.Mode {
			add(cEnt.LogicalPath, "mode_change", "", fmt.Sprintf(".git internal mode changed %04o -> %04o", bEnt.Mode, cEnt.Mode))
		}
	}

	for key, bEnt := range base.Entries {
		if _, exists := cand.Entries[key]; !exists {
			add(bEnt.LogicalPath, "delete", "", "deleted protected .git internal")
		}
	}

	sortViolations(violations)
	return violations, nil
}
