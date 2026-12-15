package sessionbundle

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/workspace"
)

var defaultExportIgnoreInternalDirs = []string{".yoke", ".claude", ".yoke-opencode"}

// WorkspaceCheckpoint identifies a verified historical workspace snapshot tree
// recorded at a settled turn boundary (used for --at-turn N exports).
type WorkspaceCheckpoint struct {
	TurnNumber    int
	SnapshotID    string
	WorkspaceID   string
	PrivateGitDir string
	TreeOID       string
	ObjectFormat  string
	BaseCommit    string
}

func hardenedGitEnv() []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+6)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "LC_ALL", "LANG", "LANGUAGE", "LC_MESSAGES",
			"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX",
			"GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT":
			continue
		default:
			out = append(out, kv)
		}
	}
	return append(out,
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
		"LANG=C",
		"LANGUAGE=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
}

func runHardenedGit(ctx context.Context, dir string, extraArgs ...string) ([]byte, error) {
	return runHardenedGitEnvStdin(ctx, dir, nil, nil, extraArgs...)
}

func runHardenedGitEnvStdin(ctx context.Context, dir string, extraEnv []string, stdin []byte, extraArgs ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	args := []string{
		"--no-replace-objects",
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.file.allow=never",
		"-c", "transfer.fsckObjects=true",
		"-c", "fetch.fsckObjects=true",
		"-c", "core.symlinks=false",
	}
	args = append(args, extraArgs...)
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	env := hardenedGitEnv()
	if len(extraEnv) > 0 {
		env = append(env, extraEnv...)
	}
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.Bytes(), fmt.Errorf("git %s: %s: %w", strings.Join(extraArgs, " "), msg, err)
		}
		return stdout.Bytes(), fmt.Errorf("git %s: %w", strings.Join(extraArgs, " "), err)
	}
	return stdout.Bytes(), nil
}

// resolveUserGlobalExcludesFile locates the user's configured global git excludes file
// via `GIT_CONFIG_NOSYSTEM=1 git config --global --includes --type=path --get core.excludesfile`
// (honoring [include] and [includeIf] directives while never reading repo-local .git/config),
// falling back to $XDG_CONFIG_HOME/git/ignore or ~/.config/git/ignore ONLY when the key is unset
// (git exit code 1). Any other git failure (malformed ~/.gitconfig, timeout, missing git,
// permission error, etc.) returns an error so callers fail closed.
func resolveUserGlobalExcludesFile(ctx context.Context, workDir string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	home, _ := os.UserHomeDir()
	xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))

	base := os.Environ()
	env := make([]string, 0, len(base)+6)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "LC_ALL", "LANG", "LANGUAGE", "LC_MESSAGES",
			"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX",
			"GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_PARAMETERS",
			"GIT_CONFIG_COUNT", "GIT_CONFIG_NOSYSTEM":
			continue
		default:
			env = append(env, kv)
		}
	}
	env = append(env,
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
		"LANG=C",
		"LANGUAGE=C",
		"GIT_CONFIG_NOSYSTEM=1",
	)

	cmd := exec.CommandContext(cmdCtx, "git", "config", "--global", "--includes", "--type=path", "--get", "core.excludesfile")
	cmd.Env = env
	if wd := strings.TrimSpace(workDir); wd != "" {
		if info, err := os.Stat(wd); err == nil && info.IsDir() {
			cmd.Dir = wd
		}
	}
	if cmd.Dir == "" && home != "" {
		if info, err := os.Stat(home); err == nil && info.IsDir() {
			cmd.Dir = home
		}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		configured := strings.TrimRight(stdout.String(), "\r\n")
		if configured == "" {
			return "", nil
		}
		cleaned := filepath.Clean(configured)
		if cleaned == os.DevNull {
			return "", nil
		}
		info, serr := os.Stat(cleaned)
		if serr != nil {
			if os.IsNotExist(serr) {
				return "", nil
			}
			return "", fmt.Errorf("stat configured global git excludes file %q: %w", cleaned, serr)
		}
		if info.Mode().IsRegular() {
			return cleaned, nil
		}
		return "", fmt.Errorf("configured global git excludes file %q is not a regular file", cleaned)
	}

	// Only exit code 1 means core.excludesfile is unset in global git config.
	// Any other failure (e.g. exit 128 on malformed ~/.gitconfig, timeout, missing git)
	// MUST fail closed rather than silently dropping the user's global excludes.
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return "", fmt.Errorf("resolve global git core.excludesfile: %s: %w", msg, err)
		}
		return "", fmt.Errorf("resolve global git core.excludesfile: %w", err)
	}

	var defaultIgnore string
	if xdg != "" {
		defaultIgnore = filepath.Join(xdg, "git", "ignore")
	} else if home != "" {
		defaultIgnore = filepath.Join(home, ".config", "git", "ignore")
	}
	if defaultIgnore != "" {
		info, serr := os.Stat(defaultIgnore)
		if serr == nil {
			if info.Mode().IsRegular() {
				return defaultIgnore, nil
			}
			return "", nil
		}
		if !os.IsNotExist(serr) {
			return "", fmt.Errorf("stat default global git excludes file %q: %w", defaultIgnore, serr)
		}
	}
	return "", nil
}

// isEnvLikePath reports whether a repo-relative path looks like a dotenv file
// (e.g. ".env", ".env.local", "config/.env.production", "prod.env").
func isEnvLikePath(rel string) bool {
	base := strings.ToLower(path.Base(rel))
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true
	}
	return false
}

func normalizeIncludePaths(raw []string) map[string]bool {
	out := make(map[string]bool, len(raw))
	for _, p := range raw {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if norm, err := workspace.NormalizeRelPath(p); err == nil {
			out[norm] = true
		}
	}
	return out
}

type exportedWorkspace struct {
	Manifest        *WorkspaceManifest
	Files           []string
	Size            int64
	IgnoredExcluded int
	IgnoredFiles    []string
	IncludeIgnored  bool
}

type privateTreeEntry struct {
	mode string
	kind string
	oid  string
	size int64
	path string
}

type workspaceExportParams struct {
	WorkDir        string
	SpecPolicy     workspace.PathPolicy
	IncludePaths   []string
	IncludeIgnored bool
	Scrubber       *Scrubber
	Checkpoint     *WorkspaceCheckpoint
	BundleDest     string
	TempBaseDir    string
	MaxBundleBytes int64
	Now            time.Time
}

// exportWorkspaceBundle snapshots workDir (or a verified historical turn checkpoint) into a
// self-contained single-commit git bundle, excluding .gitignore'd and globally-excluded files
// by default (unless IncludeIgnored is explicitly set), gating via specPolicy, refusing
// .env-like files (unless explicitly listed in IncludePaths), and scanning every exported tree
// blob for known secrets and high-confidence secret patterns before writing workspace.bundle.
func exportWorkspaceBundle(ctx context.Context, params workspaceExportParams) (exportedWorkspace, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if params.Now.IsZero() {
		params.Now = time.Now().UTC()
	}

	tmpBase := strings.TrimSpace(params.TempBaseDir)
	if tmpBase != "" {
		if err := os.MkdirAll(tmpBase, 0o700); err != nil {
			return exportedWorkspace{}, fmt.Errorf("create workspace export temp base dir: %w", err)
		}
		_ = os.Chmod(tmpBase, 0o700)
	}
	tmpStoreDir, err := os.MkdirTemp(tmpBase, "yoke-ws-export-*")
	if err != nil {
		return exportedWorkspace{}, fmt.Errorf("create temp workspace store dir: %w", err)
	}
	_ = os.Chmod(tmpStoreDir, 0o700)
	defer func() { _ = os.RemoveAll(tmpStoreDir) }()

	var globalExcludes string
	if !params.IncludeIgnored {
		var gerr error
		globalExcludes, gerr = resolveUserGlobalExcludesFile(ctx, params.WorkDir)
		if gerr != nil {
			return exportedWorkspace{}, fmt.Errorf("resolve user global git excludes (pass --include-ignored or --no-workspace to override): %w", gerr)
		}
	}

	var (
		privateGitDir string
		candidateTree string
		baseTree      string
		objFmt        string
		baseCommit    string
		ignoredFiles  []string
		wsStore       *workspace.GitWorktreeStore
	)

	if params.Checkpoint != nil {
		cp := params.Checkpoint
		origPrivateGitDir := strings.TrimSpace(cp.PrivateGitDir)
		privateGitDir = origPrivateGitDir
		candidateTree = strings.TrimSpace(cp.TreeOID)
		objFmt = strings.TrimSpace(cp.ObjectFormat)
		baseCommit = strings.TrimSpace(cp.BaseCommit)
		if privateGitDir == "" || candidateTree == "" {
			return exportedWorkspace{}, fmt.Errorf("%w: incomplete workspace checkpoint metadata", ErrNoTurnCheckpoint)
		}
		if objFmt == "" {
			objFmt = "sha1"
		}
		if !workspace.IsValidHexOID(candidateTree, objFmt) {
			return exportedWorkspace{}, fmt.Errorf("%w: invalid checkpoint tree OID %q", ErrNoTurnCheckpoint, candidateTree)
		}
		// Copy objects into a private scratch bare repo so we can evaluate ignore rules and
		// build a bundle without mutating the live WorkspaceStore's refs or HEAD.
		scratchGitDir := filepath.Join(tmpStoreDir, "checkpoint.git")
		if err := initBareRepoWithFormat(ctx, scratchGitDir, objFmt); err != nil {
			return exportedWorkspace{}, fmt.Errorf("init scratch checkpoint repo: %w", err)
		}
		if err := copyTreeViaBundle(ctx, privateGitDir, scratchGitDir, candidateTree, params.Now); err != nil {
			return exportedWorkspace{}, fmt.Errorf("%w: load checkpoint tree %s: %v", ErrNoTurnCheckpoint, candidateTree, err)
		}
		privateGitDir = scratchGitDir

		// Evaluate ignore rules directly against the checkpoint tree's own .gitignore files,
		// repository .git/info/exclude (live or snapshotted), and user global excludes (fail closed on any error).
		if !params.IncludeIgnored {
			repoRoot := ""
			if wd := strings.TrimSpace(params.WorkDir); wd != "" {
				if absWD, aerr := filepath.Abs(wd); aerr == nil {
					if topOut, terr := runHardenedGit(ctx, absWD, "rev-parse", "--show-toplevel"); terr == nil {
						repoRoot = strings.TrimSpace(string(topOut))
					}
				}
			}
			ignoredSet, ierr := listIgnoredPathsInCheckpointTree(ctx, privateGitDir, origPrivateGitDir, candidateTree, baseCommit, repoRoot, params.WorkDir, globalExcludes, tmpStoreDir)
			if ierr != nil {
				return exportedWorkspace{}, fmt.Errorf("evaluate ignored files on checkpoint tree: %w", ierr)
			}
			if len(ignoredSet) > 0 {
				var ferr error
				candidateTree, ignoredFiles, ferr = filterPrivateTree(ctx, privateGitDir, candidateTree, ignoredSet, tmpStoreDir)
				if ferr != nil {
					return exportedWorkspace{}, fmt.Errorf("filter ignored paths from checkpoint tree: %w", ferr)
				}
			}
		}
	} else {
		absWorkDir, err := filepath.Abs(strings.TrimSpace(params.WorkDir))
		if err != nil {
			return exportedWorkspace{}, fmt.Errorf("resolve workspace path: %w", err)
		}
		topOut, err := runHardenedGit(ctx, absWorkDir, "rev-parse", "--show-toplevel")
		if err != nil {
			return exportedWorkspace{}, fmt.Errorf("workspace %q is not a git repository (use --no-workspace to export transcript only): %w", absWorkDir, err)
		}
		repoRoot := strings.TrimSpace(string(topOut))

		objFmt, err = workspace.DetectRepoObjectFormat(ctx, repoRoot)
		if err != nil {
			return exportedWorkspace{}, fmt.Errorf("detect workspace object format: %w", err)
		}

		if headOut, herr := runHardenedGit(ctx, absWorkDir, "rev-parse", "--verify", "HEAD"); herr == nil {
			baseCommit = strings.TrimSpace(string(headOut))
		} else {
			return exportedWorkspace{}, fmt.Errorf("workspace %q has no HEAD commit (commit at least once or use --no-workspace)", absWorkDir)
		}

		exportFence := workspace.LeaseFence{
			SessionKey: "sessionbundle-export:" + filepath.Base(tmpStoreDir),
			HolderID:   "sessionbundle-exporter",
			FenceToken: 1,
		}
		fenceValidator := workspace.FenceValidatorFunc(func(fctx context.Context, fence workspace.LeaseFence) error {
			if fctx != nil {
				if err := fctx.Err(); err != nil {
					return err
				}
			}
			if fence != exportFence {
				return fmt.Errorf("%w: unexpected export fence", workspace.ErrStaleFence)
			}
			return nil
		})

		wsStore = workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			RootDir:                   filepath.Join(tmpStoreDir, "worktrees"),
			PrivateStoreDir:           filepath.Join(tmpStoreDir, "objects"),
			FenceValidator:            fenceValidator,
			DefaultIgnoreInternalDirs: defaultExportIgnoreInternalDirs,
			Now:                       func() time.Time { return params.Now },
		})
		defer func() { _ = wsStore.Close(context.Background()) }()

		effectivePolicy := params.SpecPolicy
		if effectivePolicy.IsEmpty() {
			effectivePolicy = workspace.PathPolicy{RWPaths: []string{"."}}
		}
		mh, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
			RepoPath:           repoRoot,
			WorktreePath:       repoRoot,
			AttachExisting:     true,
			IgnoreInternalDirs: defaultExportIgnoreInternalDirs,
			Policy:             effectivePolicy,
			Fence:              exportFence,
		})
		if err != nil {
			return exportedWorkspace{}, fmt.Errorf("materialize workspace for export: %w", err)
		}

		snap, err := wsStore.Snapshot(ctx, workspace.SnapshotReq{
			WorkspaceID: mh.WorkspaceID,
			Fence:       exportFence,
		})
		if err != nil {
			return exportedWorkspace{}, fmt.Errorf("snapshot workspace for export: %w", err)
		}

		privateGitDir = mh.PrivateGitDir
		candidateTree = snap.TreeOID
		if _, bt, _, _, ierr := wsStore.InspectVerifiedSnapshot(ctx, mh.WorkspaceID, mh.BaseSnapshotID); ierr == nil {
			baseTree = bt
		}

		// Exclude untracked files matched by repo .gitignore, .git/info/exclude, or user global excludes by default.
		if !params.IncludeIgnored {
			ignoredSet, ierr := listGitIgnoredPaths(ctx, repoRoot, globalExcludes)
			if ierr != nil {
				return exportedWorkspace{}, fmt.Errorf("list gitignored workspace files: %w", ierr)
			}
			if len(ignoredSet) > 0 {
				candidateTree, ignoredFiles, err = filterPrivateTree(ctx, privateGitDir, candidateTree, ignoredSet, tmpStoreDir)
				if err != nil {
					return exportedWorkspace{}, fmt.Errorf("exclude gitignored files from export tree: %w", err)
				}
			}
		}
	}

	// Inspect every entry in the final candidate tree inside the private bare git store.
	entries, totalFileBytes, err := listPrivateTreeEntries(ctx, privateGitDir, candidateTree)
	if err != nil {
		return exportedWorkspace{}, fmt.Errorf("list workspace files: %w", err)
	}
	files := make([]string, 0, len(entries))
	for _, ent := range entries {
		files = append(files, ent.path)
	}
	sort.Strings(files)

	// Gate 1: Refuse .env-like files (unless explicitly listed in --include-path) and spec DeniedPaths.
	allowedIncludes := normalizeIncludePaths(params.IncludePaths)
	var refusedEnv []string
	var deniedPolicy []string
	for _, rel := range files {
		if isEnvLikePath(rel) && !allowedIncludes[rel] {
			refusedEnv = append(refusedEnv, rel)
		}
		if len(params.SpecPolicy.DeniedPaths) > 0 && workspace.MatchPath(rel, params.SpecPolicy.DeniedPaths, !params.SpecPolicy.CaseSensitiveDenylists) {
			deniedPolicy = append(deniedPolicy, rel)
		}
	}
	if len(refusedEnv) > 0 {
		sort.Strings(refusedEnv)
		return exportedWorkspace{}, fmt.Errorf("%w: %s (remove or pass --include-path explicitly)", ErrEnvFileRefused, strings.Join(refusedEnv, ", "))
	}
	if len(deniedPolicy) > 0 {
		sort.Strings(deniedPolicy)
		return exportedWorkspace{}, fmt.Errorf("%w: workspace contains denied spec paths: %s", workspace.ErrPromotionRejected, strings.Join(deniedPolicy, ", "))
	}

	// Gate 2: Check spec ROPaths / restricted RWPaths against changed files if baseTree is available.
	if baseTree != "" && !params.SpecPolicy.IsEmpty() {
		if err := enforceSpecPolicyOnTreeDiff(ctx, privateGitDir, baseTree, candidateTree, params.SpecPolicy); err != nil {
			return exportedWorkspace{}, err
		}
	}

	// Gate 3: Scan every blob in the exported tree via `git cat-file --batch` for known
	// in-process secrets and high-confidence secret patterns; refuse export on any hit.
	if params.Scrubber != nil {
		hits, serr := scanTreeBlobsForSecrets(ctx, privateGitDir, entries, params.Scrubber, params.MaxBundleBytes)
		if serr != nil {
			return exportedWorkspace{}, serr
		}
		if len(hits) > 0 {
			return exportedWorkspace{}, &WorkspaceSecretError{Hits: hits}
		}
	}

	// Build a self-contained single-commit (parentless) git bundle containing only the scanned
	// candidateTree so no unscanned ancestor history blobs can ride along.
	if err := writeSingleTreeGitBundle(ctx, privateGitDir, candidateTree, objFmt, params.BundleDest, params.Now); err != nil {
		return exportedWorkspace{}, fmt.Errorf("export workspace git bundle: %w", err)
	}

	info, err := os.Stat(params.BundleDest)
	if err != nil {
		return exportedWorkspace{}, fmt.Errorf("stat exported workspace bundle: %w", err)
	}
	if params.MaxBundleBytes > 0 && info.Size() > params.MaxBundleBytes {
		_ = os.Remove(params.BundleDest)
		return exportedWorkspace{}, fmt.Errorf("%w: workspace.bundle (%d bytes) exceeds cap (%d bytes)", ErrBundleCapExceeded, info.Size(), params.MaxBundleBytes)
	}

	return exportedWorkspace{
		Manifest: &WorkspaceManifest{
			TreeOID:      candidateTree,
			ObjectFormat: objFmt,
			BaseCommit:   baseCommit,
			BundleRef:    DefaultExportBundleRef,
			FileCount:    len(files),
			TotalBytes:   totalFileBytes,
		},
		Files:           files,
		Size:            info.Size(),
		IgnoredExcluded: len(ignoredFiles),
		IgnoredFiles:    ignoredFiles,
		IncludeIgnored:  params.IncludeIgnored,
	}, nil
}

func initBareRepoWithFormat(ctx context.Context, bareDir, objFmt string) error {
	if err := os.MkdirAll(bareDir, 0o700); err != nil {
		return err
	}
	initArgs := []string{"init", "--bare"}
	fmtArgs, err := workspace.GitInitObjectFormatArgs(objFmt)
	if err != nil {
		return err
	}
	initArgs = append(initArgs, fmtArgs...)
	initArgs = append(initArgs, bareDir)
	_, err = runHardenedGit(ctx, "", initArgs...)
	return err
}

func copyTreeViaBundle(ctx context.Context, srcGitDir, dstGitDir, treeOID string, now time.Time) error {
	if _, err := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + srcGitDir}, nil, "cat-file", "-e", treeOID+"^{tree}"); err != nil {
		return fmt.Errorf("tree %s not found: %w", treeOID, err)
	}
	ts := strconv.FormatInt(now.Unix(), 10) + " +0000"
	commitEnv := []string{
		"GIT_DIR=" + srcGitDir,
		"GIT_AUTHOR_NAME=yoke-exporter",
		"GIT_AUTHOR_EMAIL=exporter@yoke.local",
		"GIT_AUTHOR_DATE=" + ts,
		"GIT_COMMITTER_NAME=yoke-exporter",
		"GIT_COMMITTER_EMAIL=exporter@yoke.local",
		"GIT_COMMITTER_DATE=" + ts,
	}
	commitOut, err := runHardenedGitEnvStdin(ctx, "", commitEnv, []byte("yoke checkpoint export\n"), "commit-tree", treeOID)
	if err != nil {
		return fmt.Errorf("commit-tree checkpoint: %w", err)
	}
	commitOID := strings.TrimSpace(string(commitOut))
	revList, err := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + srcGitDir}, nil, "rev-list", "--objects", commitOID)
	if err != nil {
		return fmt.Errorf("rev-list checkpoint: %w", err)
	}
	packBytes, err := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + srcGitDir}, revList, "pack-objects", "--stdout", "-q")
	if err != nil {
		return fmt.Errorf("pack-objects checkpoint: %w", err)
	}
	if _, err := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + dstGitDir}, packBytes, "unpack-objects", "-q"); err != nil {
		return fmt.Errorf("unpack-objects checkpoint: %w", err)
	}
	return nil
}

func excludesFileArg(globalExcludes string) string {
	if strings.TrimSpace(globalExcludes) != "" {
		return strings.TrimSpace(globalExcludes)
	}
	return "/dev/null"
}

func listGitIgnoredPaths(ctx context.Context, workDir, globalExcludes string) (map[string]bool, error) {
	out, err := runHardenedGit(ctx, workDir, "-c", "core.excludesFile="+excludesFileArg(globalExcludes), "ls-files", "--others", "--ignored", "--exclude-standard", "-z")
	if err != nil {
		return nil, err
	}
	ignored := make(map[string]bool)
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		p := strings.TrimPrefix(filepath.ToSlash(string(rec)), "./")
		if p != "" {
			ignored[p] = true
		}
	}
	return ignored, nil
}

// listIgnoredPathsInCheckpointTree evaluates .gitignore files stored inside treeOID itself,
// plus repository .git/info/exclude (from the live repo or the snapshot stored in
// origPrivateGitDir) and the user's global excludes file, against every entry of treeOID
// using a temporary index. Already-tracked files in baseCommit are preserved (matching git's
// standard ignore semantics); any missing repo exclude source or git error fails closed.
func listIgnoredPathsInCheckpointTree(
	ctx context.Context,
	privateGitDir, origPrivateGitDir, treeOID, baseCommit, repoRoot, workDir, globalExcludes, tmpDir string,
) (map[string]bool, error) {
	rawTree, err := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "ls-tree", "-r", "-z", treeOID)
	if err != nil {
		return nil, fmt.Errorf("ls-tree checkpoint: %w", err)
	}
	if len(rawTree) == 0 {
		return nil, nil
	}

	evalDir := filepath.Join(tmpDir, "ignore-eval")
	if err := os.MkdirAll(evalDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir ignore-eval dir: %w", err)
	}
	evalRoot, err := os.OpenRoot(evalDir)
	if err != nil {
		return nil, fmt.Errorf("open ignore-eval root: %w", err)
	}
	defer func() { _ = evalRoot.Close() }()

	// Extract all regular .gitignore files from the checkpoint tree into evalDir.
	for _, rec := range bytes.Split(rawTree, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		entryPath := string(rec[tab+1:])
		if len(meta) < 3 || meta[1] != "blob" || (meta[0] != "100644" && meta[0] != "100755") {
			continue
		}
		if path.Base(entryPath) != ".gitignore" {
			continue
		}
		normPath, nerr := workspace.NormalizeRelPath(entryPath)
		if nerr != nil {
			return nil, fmt.Errorf("unsafe .gitignore path %q in checkpoint tree: %w", entryPath, nerr)
		}
		blobData, berr := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "cat-file", "blob", meta[2])
		if berr != nil {
			return nil, fmt.Errorf("read checkpoint %s: %w", normPath, berr)
		}
		if dir := path.Dir(normPath); dir != "." && dir != "" {
			if merr := evalRoot.MkdirAll(dir, 0o700); merr != nil {
				return nil, fmt.Errorf("mkdir ignore-eval parent %q: %w", dir, merr)
			}
		}
		f, oerr := evalRoot.OpenFile(normPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if oerr != nil {
			return nil, fmt.Errorf("write checkpoint %s: %w", normPath, oerr)
		}
		if _, werr := f.Write(blobData); werr != nil {
			_ = f.Close()
			return nil, werr
		}
		if cerr := f.Close(); cerr != nil {
			return nil, cerr
		}
	}

	// Collect repository .git/info/exclude rule sets to evaluate against the checkpoint tree.
	// When WorkDir is reachable, evaluate BOTH the live .git/info/exclude and any saved
	// yoke-source-exclude snapshot and take the set union of ignored paths so neither a
	// removed/negated live rule nor a newly added live rule can leak ignored files.
	// When WorkDir is no longer reachable, the saved snapshot is mandatory (fail closed).
	var excludeRuleSets [][]byte
	if repoRoot != "" {
		infoDirOut, ierr := runHardenedGit(ctx, repoRoot, "rev-parse", "--git-path", "info/exclude")
		if ierr != nil {
			return nil, fmt.Errorf("resolve repository info/exclude: %w", ierr)
		}
		excSrc := strings.TrimSpace(string(infoDirOut))
		if !filepath.IsAbs(excSrc) {
			excSrc = filepath.Join(repoRoot, excSrc)
		}
		liveData, rerr := os.ReadFile(excSrc)
		if rerr != nil && !os.IsNotExist(rerr) {
			return nil, fmt.Errorf("read repository info/exclude: %w", rerr)
		}
		excludeRuleSets = append(excludeRuleSets, liveData)

		snapExcPath := filepath.Join(origPrivateGitDir, "info", "yoke-source-exclude")
		if fi, serr := os.Lstat(snapExcPath); serr == nil {
			if !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("saved info/exclude snapshot %q is not a regular file", snapExcPath)
			}
			snapData, srerr := os.ReadFile(snapExcPath)
			if srerr != nil {
				return nil, fmt.Errorf("read saved info/exclude snapshot: %w", srerr)
			}
			if !bytes.Equal(snapData, liveData) {
				excludeRuleSets = append(excludeRuleSets, snapData)
			}
		} else if !os.IsNotExist(serr) {
			return nil, fmt.Errorf("stat saved info/exclude snapshot: %w", serr)
		}
	} else {
		snapExcPath := filepath.Join(origPrivateGitDir, "info", "yoke-source-exclude")
		fi, serr := os.Lstat(snapExcPath)
		if serr != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("workspace %q is no longer a readable git repository and checkpoint has no saved .git/info/exclude snapshot (pass --include-ignored or --no-workspace)", workDir)
		}
		snapData, rerr := os.ReadFile(snapExcPath)
		if rerr != nil {
			return nil, fmt.Errorf("read saved info/exclude snapshot: %w", rerr)
		}
		excludeRuleSets = append(excludeRuleSets, snapData)
	}

	idxPath := filepath.Join(tmpDir, "ignore-eval.index")
	_ = os.Remove(idxPath)
	idxEnv := []string{
		"GIT_DIR=" + privateGitDir,
		"GIT_INDEX_FILE=" + idxPath,
	}
	if _, err := runHardenedGitEnvStdin(ctx, "", idxEnv, rawTree, "update-index", "-z", "--index-info"); err != nil {
		return nil, fmt.Errorf("populate checkpoint ignore index: %w", err)
	}

	// Files that were already tracked in baseCommit are committed repository files, not untracked ignored files.
	trackedInBase := make(map[string]bool)
	if repoRoot != "" && strings.TrimSpace(baseCommit) != "" {
		if baseOut, berr := runHardenedGit(ctx, repoRoot, "ls-tree", "-r", "--name-only", "-z", strings.TrimSpace(baseCommit)); berr == nil {
			for _, rec := range bytes.Split(baseOut, []byte{0}) {
				if len(rec) == 0 {
					continue
				}
				p := strings.TrimPrefix(filepath.ToSlash(string(rec)), "./")
				if p != "" {
					trackedInBase[p] = true
				}
			}
		}
	}

	dstInfo := filepath.Join(privateGitDir, "info")
	if merr := os.MkdirAll(dstInfo, 0o700); merr != nil {
		return nil, merr
	}
	dstExclude := filepath.Join(dstInfo, "exclude")
	lsEnv := []string{
		"GIT_DIR=" + privateGitDir,
		"GIT_WORK_TREE=" + evalDir,
		"GIT_INDEX_FILE=" + idxPath,
	}
	ignored := make(map[string]bool)
	for _, rules := range excludeRuleSets {
		if werr := os.WriteFile(dstExclude, rules, 0o600); werr != nil {
			return nil, werr
		}
		lsOut, lerr := runHardenedGitEnvStdin(ctx, evalDir, lsEnv, nil, "-c", "core.excludesFile="+excludesFileArg(globalExcludes), "ls-files", "-i", "-c", "--exclude-standard", "-z")
		if lerr != nil {
			return nil, fmt.Errorf("ls-files ignored on checkpoint tree: %w", lerr)
		}
		for _, rec := range bytes.Split(lsOut, []byte{0}) {
			if len(rec) == 0 {
				continue
			}
			p := strings.TrimPrefix(filepath.ToSlash(string(rec)), "./")
			if p != "" && !trackedInBase[p] {
				ignored[p] = true
			}
		}
	}
	return ignored, nil
}

func filterPrivateTree(ctx context.Context, privateGitDir, treeOID string, excludePaths map[string]bool, tmpDir string) (string, []string, error) {
	raw, err := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "ls-tree", "-r", "-z", treeOID)
	if err != nil {
		return "", nil, fmt.Errorf("ls-tree for filter: %w", err)
	}
	var kept bytes.Buffer
	var excluded []string
	for _, rec := range bytes.Split(raw, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		entryPath := strings.TrimPrefix(filepath.ToSlash(string(rec[tab+1:])), "./")
		if excludePaths[entryPath] {
			excluded = append(excluded, entryPath)
			continue
		}
		kept.Write(rec)
		kept.WriteByte(0)
	}
	if len(excluded) == 0 {
		return treeOID, nil, nil
	}
	sort.Strings(excluded)
	idxPath := filepath.Join(tmpDir, "filtered.index")
	_ = os.Remove(idxPath)
	env := []string{
		"GIT_DIR=" + privateGitDir,
		"GIT_INDEX_FILE=" + idxPath,
	}
	if kept.Len() > 0 {
		if _, err := runHardenedGitEnvStdin(ctx, "", env, kept.Bytes(), "update-index", "-z", "--index-info"); err != nil {
			return "", nil, fmt.Errorf("update-index filtered tree: %w", err)
		}
	}
	newTreeOut, err := runHardenedGitEnvStdin(ctx, "", env, nil, "write-tree")
	if err != nil {
		return "", nil, fmt.Errorf("write-tree filtered tree: %w", err)
	}
	return strings.TrimSpace(string(newTreeOut)), excluded, nil
}

func enforceSpecPolicyOnTreeDiff(ctx context.Context, privateGitDir, baseTree, candTree string, policy workspace.PathPolicy) error {
	out, err := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "diff-tree", "-r", "--name-only", "-z", baseTree, candTree)
	if err != nil {
		return nil
	}
	var violations []string
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(string(rec)), "./")
		if len(policy.ROPaths) > 0 && workspace.MatchPath(rel, policy.ROPaths, false) {
			violations = append(violations, rel+" (ro_paths)")
			continue
		}
		if len(policy.RWPaths) > 0 && !workspace.MatchPath(rel, policy.RWPaths, false) {
			violations = append(violations, rel+" (outside rw_paths)")
		}
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		return fmt.Errorf("%w: workspace mutations violate spec policy: %s", workspace.ErrPromotionRejected, strings.Join(violations, ", "))
	}
	return nil
}

func scanTreeBlobsForSecrets(
	ctx context.Context,
	privateGitDir string,
	entries []privateTreeEntry,
	scrubber *Scrubber,
	maxTotalScanBytes int64,
) ([]WorkspaceSecretHit, error) {
	var blobs []privateTreeEntry
	for _, ent := range entries {
		if ent.kind == "blob" && ent.mode != "160000" {
			blobs = append(blobs, ent)
		}
	}
	if len(blobs) == 0 {
		return nil, nil
	}

	var stdinBuf bytes.Buffer
	for _, b := range blobs {
		stdinBuf.WriteString(b.oid)
		stdinBuf.WriteByte('\n')
	}

	args := []string{
		"--no-replace-objects",
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.file.allow=never",
		"-c", "core.symlinks=false",
		"cat-file", "--batch",
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(hardenedGitEnv(), "GIT_DIR="+privateGitDir)
	cmd.Stdin = bytes.NewReader(stdinBuf.Bytes())
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("cat-file stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start git cat-file --batch: %w", err)
	}

	br := bufio.NewReaderSize(stdoutPipe, 64*1024)
	var allHits []WorkspaceSecretHit
	var scannedTotal int64
	scanCap := maxTotalScanBytes
	if scanCap <= 0 {
		scanCap = DefaultMaxWorkspaceBundleBytes
	}
	readErr := error(nil)
	for _, ent := range blobs {
		headerLine, rerr := br.ReadString('\n')
		if rerr != nil {
			readErr = fmt.Errorf("read cat-file header for %q: %w", ent.path, rerr)
			break
		}
		fields := strings.Fields(strings.TrimRight(headerLine, "\r\n"))
		if len(fields) != 3 || fields[1] != "blob" {
			readErr = fmt.Errorf("unexpected cat-file header %q for %q", strings.TrimSpace(headerLine), ent.path)
			break
		}
		sz, serr := strconv.ParseInt(fields[2], 10, 64)
		if serr != nil || sz < 0 {
			readErr = fmt.Errorf("invalid blob size %q for %q", fields[2], ent.path)
			break
		}
		if sz > scanCap {
			readErr = fmt.Errorf("%w: workspace file %q (%d bytes) exceeds workspace cap (%d bytes)", ErrBundleCapExceeded, ent.path, sz, scanCap)
			break
		}
		data := make([]byte, sz)
		if _, rerr := io.ReadFull(br, data); rerr != nil {
			readErr = fmt.Errorf("read blob payload for %q: %w", ent.path, rerr)
			break
		}
		if nl, rerr := br.ReadByte(); rerr != nil || nl != '\n' {
			readErr = fmt.Errorf("missing newline after cat-file blob %q", ent.path)
			break
		}
		scannedTotal += sz
		if hits := scrubber.ScanWorkspaceBlob(ent.path, data); len(hits) > 0 {
			allHits = append(allHits, hits...)
		}
	}

	if readErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, readErr
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git cat-file --batch: %s: %w", strings.TrimSpace(stderr.String()), err)
	}
	sort.Slice(allHits, func(i, j int) bool {
		if allHits[i].Path != allHits[j].Path {
			return allHits[i].Path < allHits[j].Path
		}
		return allHits[i].Category < allHits[j].Category
	})
	return allHits, nil
}

func writeSingleTreeGitBundle(ctx context.Context, privateGitDir, treeOID, objFmt, bundleDest string, now time.Time) error {
	absBundle, err := filepath.Abs(bundleDest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(absBundle), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(absBundle, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = os.Remove(absBundle)
		}
	}()

	ts := strconv.FormatInt(now.Unix(), 10) + " +0000"
	commitEnv := []string{
		"GIT_DIR=" + privateGitDir,
		"GIT_AUTHOR_NAME=yoke-exporter",
		"GIT_AUTHOR_EMAIL=exporter@yoke.local",
		"GIT_AUTHOR_DATE=" + ts,
		"GIT_COMMITTER_NAME=yoke-exporter",
		"GIT_COMMITTER_EMAIL=exporter@yoke.local",
		"GIT_COMMITTER_DATE=" + ts,
	}
	commitOut, err := runHardenedGitEnvStdin(ctx, "", commitEnv, []byte("yoke session export snapshot\n"), "commit-tree", treeOID)
	if err != nil {
		return fmt.Errorf("commit-tree export: %w", err)
	}
	commitOID := strings.TrimSpace(string(commitOut))

	gitEnv := []string{"GIT_DIR=" + privateGitDir}
	if _, err := runHardenedGitEnvStdin(ctx, "", gitEnv, nil, "update-ref", "--no-deref", DefaultExportBundleRef, commitOID); err != nil {
		return fmt.Errorf("update export ref: %w", err)
	}
	defer func() {
		_, _ = runHardenedGitEnvStdin(context.Background(), "", gitEnv, nil, "update-ref", "-d", DefaultExportBundleRef)
	}()
	if _, err := runHardenedGitEnvStdin(ctx, "", gitEnv, nil, "symbolic-ref", "HEAD", DefaultExportBundleRef); err != nil {
		return fmt.Errorf("point export HEAD: %w", err)
	}
	bundleBytes, err := runHardenedGitEnvStdin(ctx, "", gitEnv, nil, "bundle", "create", "-q", "-", "HEAD", DefaultExportBundleRef)
	if err != nil {
		return fmt.Errorf("bundle create: %w", err)
	}
	gotFmt, err := workspace.InspectBundleHeader(bundleBytes)
	if err != nil {
		return fmt.Errorf("verify exported bundle header: %w", err)
	}
	if objFmt != "" && gotFmt != objFmt {
		return fmt.Errorf("exported bundle format %q does not match %q", gotFmt, objFmt)
	}
	if _, err := f.Write(bundleBytes); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	committed = true
	return nil
}

func listPrivateTreeEntries(ctx context.Context, privateGitDir, treeOID string) ([]privateTreeEntry, int64, error) {
	stdout, err := runHardenedGitEnvStdin(ctx, "", []string{"GIT_DIR=" + privateGitDir}, nil, "ls-tree", "-r", "-l", "-z", treeOID)
	if err != nil {
		return nil, 0, fmt.Errorf("git ls-tree: %w", err)
	}
	var entries []privateTreeEntry
	var totalBytes int64
	for _, rec := range bytes.Split(stdout, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		entryPath := string(rec[tab+1:])
		if len(meta) < 3 {
			continue
		}
		var sz int64
		if len(meta) >= 4 && meta[3] != "-" {
			if parsed, perr := strconv.ParseInt(meta[3], 10, 64); perr == nil && parsed > 0 {
				sz = parsed
				totalBytes += sz
			}
		}
		entries = append(entries, privateTreeEntry{
			mode: meta[0],
			kind: meta[1],
			oid:  meta[2],
			size: sz,
			path: entryPath,
		})
	}
	return entries, totalBytes, nil
}

type workspaceImportOpts struct {
	RepoPath     string
	NewRepoDir   string
	WorktreesDir string
	TempBaseDir  string
	SessionID    string
	ImportID     string
}

type workspaceImportResult struct {
	Cwd            string
	WorktreePath   string
	WorktreeBranch string
	WorkspaceRef   string
	TreeOID        string
}

// importWorkspaceBundle verifies and validates workspace.bundle inside a private 0700
// quarantine bare repository first so a rejected bundle never writes any object or ref to
// the importer's --repo. Requires a single parentless snapshot commit and transfers only
// a rebuilt parentless commit of the validated tree into --repo or --new-repo without
// touching any existing checkout. On any error, all refs, worktrees, and created dirs are rolled back.
func importWorkspaceBundle(
	ctx context.Context,
	bundlePath string,
	wm *WorkspaceManifest,
	opts workspaceImportOpts,
) (workspaceImportResult, func(), error) {
	noop := func() {}
	repoFlag := strings.TrimSpace(opts.RepoPath)
	newRepoFlag := strings.TrimSpace(opts.NewRepoDir)
	if repoFlag == "" && newRepoFlag == "" {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: bundle contains a workspace snapshot; specify --repo <existing-repo> or --new-repo <dir>", ErrWorkspaceFlagRequired)
	}
	if repoFlag != "" && newRepoFlag != "" {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: specify either --repo or --new-repo, not both", ErrHostileBundle)
	}

	hdrBytes, err := readFilePrefix(bundlePath, 64*1024)
	if err != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: read workspace.bundle header: %v", ErrHostileBundle, err)
	}
	bundleFmt, err := workspace.InspectBundleHeader(hdrBytes)
	if err != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: invalid workspace.bundle header: %v", ErrHostileBundle, err)
	}
	if wm != nil && strings.TrimSpace(wm.ObjectFormat) != "" && strings.TrimSpace(wm.ObjectFormat) != bundleFmt {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: workspace.bundle format %q does not match manifest %q", ErrHostileBundle, bundleFmt, wm.ObjectFormat)
	}
	if err := workspace.CheckHostGitSupportsFormat(ctx, bundleFmt); err != nil {
		return workspaceImportResult{}, noop, err
	}

	var (
		targetRepo string
		absNewRepo string
	)
	if newRepoFlag != "" {
		absNew, aerr := filepath.Abs(newRepoFlag)
		if aerr != nil {
			return workspaceImportResult{}, noop, fmt.Errorf("resolve --new-repo path: %w", aerr)
		}
		if info, serr := os.Stat(absNew); serr == nil {
			if !info.IsDir() {
				return workspaceImportResult{}, noop, fmt.Errorf("--new-repo %q exists and is not a directory", absNew)
			}
			ents, rerr := os.ReadDir(absNew)
			if rerr != nil {
				return workspaceImportResult{}, noop, fmt.Errorf("read --new-repo %q: %w", absNew, rerr)
			}
			if len(ents) > 0 {
				return workspaceImportResult{}, noop, fmt.Errorf("--new-repo %q must be an empty or non-existent directory", absNew)
			}
		} else if !os.IsNotExist(serr) {
			return workspaceImportResult{}, noop, serr
		}
		absNewRepo = absNew
	} else {
		absRepo, aerr := filepath.Abs(repoFlag)
		if aerr != nil {
			return workspaceImportResult{}, noop, fmt.Errorf("resolve --repo path: %w", aerr)
		}
		topOut, terr := runHardenedGit(ctx, absRepo, "rev-parse", "--show-toplevel")
		if terr != nil {
			return workspaceImportResult{}, noop, fmt.Errorf("--repo %q is not a valid git repository: %w", absRepo, terr)
		}
		targetRepo = strings.TrimSpace(string(topOut))
		repoFmt, ferr := workspace.DetectRepoObjectFormat(ctx, targetRepo)
		if ferr != nil {
			return workspaceImportResult{}, noop, fmt.Errorf("detect --repo object format: %w", ferr)
		}
		if repoFmt != bundleFmt {
			return workspaceImportResult{}, noop, fmt.Errorf("%w: target --repo uses %q but bundle uses %q", workspace.ErrObjectFormatMismatch, repoFmt, bundleFmt)
		}
	}

	// Quarantine phase: unbundle and validate inside a private 0700 bare repo under TempBaseDir.
	qBase := strings.TrimSpace(opts.TempBaseDir)
	if qBase != "" {
		if err := os.MkdirAll(qBase, 0o700); err != nil {
			return workspaceImportResult{}, noop, fmt.Errorf("create quarantine base dir: %w", err)
		}
		_ = os.Chmod(qBase, 0o700)
	}
	quarantineRoot, err := os.MkdirTemp(qBase, "yoke-import-quarantine-*")
	if err != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("create quarantine dir: %w", err)
	}
	_ = os.Chmod(quarantineRoot, 0o700)
	defer func() { _ = os.RemoveAll(quarantineRoot) }()

	quarantineRepo := filepath.Join(quarantineRoot, "repo.git")
	if err := initBareRepoWithFormat(ctx, quarantineRepo, bundleFmt); err != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("init quarantine repo: %w", err)
	}

	// 1. Verify git bundle integrity inside quarantine.
	if _, verr := runHardenedGit(ctx, quarantineRepo, "bundle", "verify", bundlePath); verr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: git bundle verify failed: %v", ErrHostileBundle, verr)
	}

	// 2. Inspect bundle heads and choose the exported ref.
	headsOut, herr := runHardenedGit(ctx, quarantineRepo, "bundle", "list-heads", bundlePath)
	if herr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: git bundle list-heads failed: %v", ErrHostileBundle, herr)
	}
	wantRef := ""
	if wm != nil {
		wantRef = strings.TrimSpace(wm.BundleRef)
	}
	srcRef := pickBundleSourceRef(string(headsOut), wantRef)
	if srcRef == "" {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: workspace.bundle contains no usable ref", ErrHostileBundle)
	}

	// 3. Unbundle inside quarantine with fsck enabled and bind quarantine ref.
	unbundleOut, uerr := runHardenedGit(ctx, quarantineRepo, "bundle", "unbundle", bundlePath)
	if uerr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: git bundle unbundle failed: %v", ErrHostileBundle, uerr)
	}
	commitOID := pickBundleCommitOID(string(unbundleOut), srcRef)
	if commitOID == "" || !workspace.IsValidHexOID(commitOID, bundleFmt) {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: workspace.bundle unbundle did not yield a valid commit OID for %q", ErrHostileBundle, srcRef)
	}
	const quarantineRef = "refs/yoke/quarantine/import"
	if _, rerr := runHardenedGit(ctx, quarantineRepo, "update-ref", "--no-deref", quarantineRef, commitOID); rerr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: bind quarantine ref: %v", ErrHostileBundle, rerr)
	}

	// 4. Require a single parentless snapshot commit so no unvalidated ancestor history can enter --repo.
	parentsOut, perr := runHardenedGit(ctx, quarantineRepo, "rev-list", "--parents", "-n", "1", quarantineRef)
	if perr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: inspect commit parents in workspace.bundle: %v", ErrHostileBundle, perr)
	}
	parentFields := strings.Fields(strings.TrimSpace(string(parentsOut)))
	if len(parentFields) != 1 || parentFields[0] != commitOID {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: workspace.bundle commit must be a single parentless snapshot commit (found %d parent(s))", ErrHostileBundle, maxInt(0, len(parentFields)-1))
	}

	// 5. Verify commit's tree OID against manifest (if present).
	treeOut, terr := runHardenedGit(ctx, quarantineRepo, "rev-parse", "--verify", quarantineRef+"^{tree}")
	if terr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: resolve imported tree OID: %v", ErrHostileBundle, terr)
	}
	actualTreeOID := strings.TrimSpace(string(treeOut))
	if wm != nil && strings.TrimSpace(wm.TreeOID) != "" && strings.TrimSpace(wm.TreeOID) != actualTreeOID {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: imported tree OID %q does not match manifest %q", ErrHostileBundle, actualTreeOID, wm.TreeOID)
	}

	// 6. Validate every entry in the quarantined tree before touching --repo or disk.
	entries, verr := workspace.ValidateGitTreeForImport(ctx, quarantineRepo, quarantineRef)
	if verr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("%w: unsafe git tree in workspace.bundle: %v", ErrHostileBundle, verr)
	}

	// Rebuild a fresh parentless commit from the validated tree inside quarantine and pack only
	// that single commit into validated.bundle so zero unvalidated objects can enter --repo.
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10) + " +0000"
	cleanCommitOut, cerr := runHardenedGitEnvStdin(ctx, quarantineRepo, []string{
		"GIT_AUTHOR_NAME=yoke-importer",
		"GIT_AUTHOR_EMAIL=importer@yoke.local",
		"GIT_AUTHOR_DATE=" + ts,
		"GIT_COMMITTER_NAME=yoke-importer",
		"GIT_COMMITTER_EMAIL=importer@yoke.local",
		"GIT_COMMITTER_DATE=" + ts,
	}, []byte("yoke imported workspace snapshot\n"), "commit-tree", actualTreeOID)
	if cerr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("build validated snapshot commit: %w", cerr)
	}
	cleanCommitOID := strings.TrimSpace(string(cleanCommitOut))
	const validatedRef = "refs/yoke/quarantine/validated"
	if _, uerr := runHardenedGit(ctx, quarantineRepo, "update-ref", "--no-deref", validatedRef, cleanCommitOID); uerr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("bind validated quarantine ref: %w", uerr)
	}
	cleanBundlePath := filepath.Join(quarantineRoot, "validated.bundle")
	if _, berr := runHardenedGit(ctx, quarantineRepo, "bundle", "create", "-q", cleanBundlePath, validatedRef); berr != nil {
		return workspaceImportResult{}, noop, fmt.Errorf("repack validated commit from quarantine: %w", berr)
	}

	// Transfer phase: quarantine validation succeeded; now transfer into the target repository.
	var (
		createdNewRepoDir bool
		createdNewRepoAt  string
		fetchedImportRef  string
		createdWtDir      string
		createdBranch     string
	)
	importRef := "refs/yoke/imports/" + opts.ImportID
	branchName := "yoke/import-" + opts.SessionID

	rollback := func() {
		bg := context.Background()
		if createdWtDir != "" && targetRepo != "" && !createdNewRepoDir {
			_ = workspace.WithRepoWorktreeLock(targetRepo, func() error {
				_, _ = runHardenedGit(bg, targetRepo, "worktree", "remove", "--force", createdWtDir)
				return nil
			})
			_ = os.RemoveAll(createdWtDir)
		}
		if createdBranch != "" && targetRepo != "" && !createdNewRepoDir {
			_, _ = runHardenedGit(bg, targetRepo, "branch", "-D", createdBranch)
		}
		if fetchedImportRef != "" && targetRepo != "" && !createdNewRepoDir {
			_, _ = runHardenedGit(bg, targetRepo, "update-ref", "-d", fetchedImportRef)
		}
		if createdNewRepoDir && createdNewRepoAt != "" {
			_ = os.RemoveAll(createdNewRepoAt)
		}
	}

	if absNewRepo != "" {
		if merr := os.MkdirAll(absNewRepo, 0o755); merr != nil {
			return workspaceImportResult{}, noop, fmt.Errorf("create --new-repo %q: %w", absNewRepo, merr)
		}
		createdNewRepoDir = true
		createdNewRepoAt = absNewRepo
		initArgs := []string{"init"}
		fmtArgs, ferr := workspace.GitInitObjectFormatArgs(bundleFmt)
		if ferr != nil {
			rollback()
			return workspaceImportResult{}, noop, ferr
		}
		initArgs = append(initArgs, fmtArgs...)
		initArgs = append(initArgs, absNewRepo)
		if _, ierr := runHardenedGit(ctx, "", initArgs...); ierr != nil {
			rollback()
			return workspaceImportResult{}, noop, fmt.Errorf("git init --new-repo: %w", ierr)
		}
		targetRepo = absNewRepo
	}

	if _, uerr := runHardenedGit(ctx, targetRepo, "bundle", "unbundle", cleanBundlePath); uerr != nil {
		rollback()
		return workspaceImportResult{}, noop, fmt.Errorf("transfer validated commit into target repo: %w", uerr)
	}
	if _, rerr := runHardenedGit(ctx, targetRepo, "update-ref", "--no-deref", importRef, cleanCommitOID); rerr != nil {
		rollback()
		return workspaceImportResult{}, noop, fmt.Errorf("bind import ref %q: %w", importRef, rerr)
	}
	fetchedImportRef = importRef

	// Materialize cleanly without touching the importer's existing checkout.
	if createdNewRepoDir {
		if _, berr := runHardenedGit(ctx, targetRepo, "update-ref", "refs/heads/"+branchName, importRef); berr != nil {
			rollback()
			return workspaceImportResult{}, noop, fmt.Errorf("create branch in new repo: %w", berr)
		}
		if _, serr := runHardenedGit(ctx, targetRepo, "symbolic-ref", "HEAD", "refs/heads/"+branchName); serr != nil {
			rollback()
			return workspaceImportResult{}, noop, fmt.Errorf("point HEAD in new repo: %w", serr)
		}
		if merr := workspace.MaterializeValidatedTreeForImport(ctx, targetRepo, targetRepo, entries); merr != nil {
			rollback()
			return workspaceImportResult{}, noop, fmt.Errorf("materialize validated tree into new repo: %w", merr)
		}
		if _, rerr := runHardenedGit(ctx, targetRepo, "reset", "--mixed", "HEAD"); rerr != nil {
			rollback()
			return workspaceImportResult{}, noop, fmt.Errorf("sync index in new repo: %w", rerr)
		}
		return workspaceImportResult{
			Cwd:            targetRepo,
			WorktreePath:   targetRepo,
			WorktreeBranch: branchName,
			WorkspaceRef:   importRef,
			TreeOID:        actualTreeOID,
		}, rollback, nil
	}

	// Existing --repo: allocate isolated linked worktree under WorktreesDir.
	if strings.TrimSpace(opts.WorktreesDir) == "" {
		rollback()
		return workspaceImportResult{}, noop, fmt.Errorf("worktrees directory is required for --repo import")
	}
	if err := os.MkdirAll(opts.WorktreesDir, 0o700); err != nil {
		rollback()
		return workspaceImportResult{}, noop, fmt.Errorf("create worktrees dir: %w", err)
	}
	wtDir := filepath.Join(opts.WorktreesDir, opts.SessionID)
	err = workspace.WithRepoWorktreeLock(targetRepo, func() error {
		_, werr := runHardenedGit(ctx, targetRepo, "worktree", "add", "--no-checkout", "-b", branchName, wtDir, importRef)
		return werr
	})
	if err != nil {
		rollback()
		return workspaceImportResult{}, noop, fmt.Errorf("create isolated worktree: %w", err)
	}
	createdWtDir = wtDir
	createdBranch = branchName

	if merr := workspace.MaterializeValidatedTreeForImport(ctx, targetRepo, wtDir, entries); merr != nil {
		rollback()
		return workspaceImportResult{}, noop, fmt.Errorf("materialize validated tree into worktree: %w", merr)
	}
	if _, rerr := runHardenedGit(ctx, wtDir, "reset", "--mixed", "HEAD"); rerr != nil {
		rollback()
		return workspaceImportResult{}, noop, fmt.Errorf("sync index in worktree: %w", rerr)
	}

	return workspaceImportResult{
		Cwd:            wtDir,
		WorktreePath:   wtDir,
		WorktreeBranch: branchName,
		WorkspaceRef:   importRef,
		TreeOID:        actualTreeOID,
	}, rollback, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func pickBundleSourceRef(listHeadsOut, wantRef string) string {
	var firstRef, headRef string
	for _, line := range strings.Split(listHeadsOut, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		ref := fields[1]
		if wantRef != "" && ref == wantRef {
			return ref
		}
		if ref == "HEAD" {
			headRef = ref
		}
		if firstRef == "" {
			firstRef = ref
		}
	}
	if headRef != "" {
		return headRef
	}
	return firstRef
}

func pickBundleCommitOID(unbundleOut, wantRef string) string {
	var firstOID, headOID string
	for _, line := range strings.Split(unbundleOut, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		oid, ref := fields[0], fields[1]
		if wantRef != "" && ref == wantRef {
			return oid
		}
		if ref == "HEAD" {
			headOID = oid
		}
		if firstOID == "" {
			firstOID = oid
		}
	}
	if headOID != "" {
		return headOID
	}
	return firstOID
}

func readFilePrefix(p string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, maxBytes)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return nil, err
	}
	return buf[:n], nil
}
