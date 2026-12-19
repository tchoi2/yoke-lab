package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tchoi2/yoke/internal/boundedout"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

const (
	defaultReadLimitBytes     = 1 << 20
	defaultDownloadLimitBytes = 64 << 20
)

// BwrapExecutorConfig configures the benchmark-side WorkspaceExecutor adapter
// over a sandbox.Provider (proposal decision D3).
type BwrapExecutorConfig struct {
	Provider            sandbox.Provider
	WorkDir             string
	HomeDir             string
	ROPaths             []string
	DeniedPaths         []string
	ToolchainRO         []string
	ExtraBins           []string
	GOROOT              string
	AllowEmptyToolchain bool
	Limits              sandbox.ResourceLimits
	Network             sandbox.NetworkSpec
}

// BwrapExecutor implements executor.WorkspaceExecutor for the workload benchmark
// harness by pairing confined host workspace file operations with jailed Exec
// launches through bwrap.Provider (proposal decision D3).
type BwrapExecutor struct {
	provider    sandbox.Provider
	workDir     string
	workDirReal string
	homeDir     string
	roPaths     []string
	deniedPaths []string
	toolchainRO []string
	extraBins   []string
	goRoot      string
	limits      sandbox.ResourceLimits
	network     sandbox.NetworkSpec

	guestPeakRSS atomic.Int64
}

var _ executor.WorkspaceExecutor = (*BwrapExecutor)(nil)

// NewBwrapExecutor constructs a confined benchmark WorkspaceExecutor over bwrap.Provider.
func NewBwrapExecutor(cfg BwrapExecutorConfig) (*BwrapExecutor, error) {
	if cfg.Provider == nil {
		return nil, fmt.Errorf("bwrap executor requires a non-nil sandbox.Provider")
	}
	wd := strings.TrimSpace(cfg.WorkDir)
	if wd == "" {
		return nil, fmt.Errorf("bwrap executor requires non-empty WorkDir")
	}
	absWD, err := filepath.Abs(wd)
	if err != nil {
		return nil, fmt.Errorf("resolve WorkDir %q: %w", wd, err)
	}
	if err := os.MkdirAll(absWD, 0o755); err != nil {
		return nil, fmt.Errorf("create WorkDir %q: %w", absWD, err)
	}
	realWD, err := filepath.EvalSymlinks(absWD)
	if err != nil {
		realWD = absWD
	}

	hd := strings.TrimSpace(cfg.HomeDir)
	if hd == "" {
		hd = filepath.Join(absWD, ".bench-home")
	}
	absHD, err := filepath.Abs(hd)
	if err != nil {
		return nil, fmt.Errorf("resolve HomeDir %q: %w", hd, err)
	}
	if err := os.MkdirAll(absHD, 0o755); err != nil {
		return nil, fmt.Errorf("create HomeDir %q: %w", absHD, err)
	}

	tcRO := append([]string(nil), cfg.ToolchainRO...)
	extraBins := append([]string(nil), cfg.ExtraBins...)
	goRoot := strings.TrimSpace(cfg.GOROOT)
	if !cfg.AllowEmptyToolchain && len(tcRO) == 0 && len(extraBins) == 0 && goRoot == "" {
		tcRO, extraBins, goRoot = DiscoverHostToolchains()
	}

	return &BwrapExecutor{
		provider:    cfg.Provider,
		workDir:     absWD,
		workDirReal: realWD,
		homeDir:     absHD,
		roPaths:     append([]string(nil), cfg.ROPaths...),
		deniedPaths: append([]string(nil), cfg.DeniedPaths...),
		toolchainRO: tcRO,
		extraBins:   extraBins,
		goRoot:      goRoot,
		limits:      cfg.Limits,
		network:     cfg.Network,
	}, nil
}

// WorkDir returns the host path of the sandbox workspace root.
func (e *BwrapExecutor) WorkDir() string { return e.workDir }

// HomeDir returns the host path of the sandbox private HOME directory.
func (e *BwrapExecutor) HomeDir() string { return e.homeDir }

// ResetPeakRSS resets the observed guest peak RSS counter before a phase.
func (e *BwrapExecutor) ResetPeakRSS() { e.guestPeakRSS.Store(0) }

// PeakRSSBytes returns the highest guest RSS (in bytes) sampled since ResetPeakRSS.
func (e *BwrapExecutor) PeakRSSBytes() int64 { return e.guestPeakRSS.Load() }

func (e *BwrapExecutor) recordGuestPeak(v int64) {
	for {
		cur := e.guestPeakRSS.Load()
		if v <= cur {
			return
		}
		if e.guestPeakRSS.CompareAndSwap(cur, v) {
			return
		}
	}
}

// ResourceLimitsForSize maps proposal Section 5 size profiles (S, M, L) to
// sandbox.ResourceLimits calibrated to host CPU count so Go/Python thread pools
// do not spuriously hit pids.max on high-core hosts.
func ResourceLimitsForSize(size string) (sandbox.ResourceLimits, error) {
	nproc := runtime.NumCPU()
	if nproc < 1 {
		nproc = 1
	}
	maxInt64 := func(a, b int64) int64 {
		if a > b {
			return a
		}
		return b
	}
	switch strings.ToUpper(strings.TrimSpace(size)) {
	case "S":
		return sandbox.ResourceLimits{
			MaxCPUPercent:    200,
			MaxMemoryBytes:   4 << 30,
			MaxPIDs:          maxInt64(512, int64(3*nproc)),
			MaxFileSizeBytes: 512 << 20,
			TmpfsSizeBytes:   512 << 20,
		}, nil
	case "", "M":
		return sandbox.ResourceLimits{
			MaxCPUPercent:    400,
			MaxMemoryBytes:   8 << 30,
			MaxPIDs:          maxInt64(1024, int64(4*nproc)),
			MaxFileSizeBytes: 1 << 30,
			TmpfsSizeBytes:   1 << 30,
		}, nil
	case "L":
		return sandbox.ResourceLimits{
			MaxCPUPercent:    800,
			MaxMemoryBytes:   16 << 30,
			MaxPIDs:          maxInt64(2048, int64(6*nproc)),
			MaxFileSizeBytes: 2 << 30,
			TmpfsSizeBytes:   2 << 30,
		}, nil
	default:
		return sandbox.ResourceLimits{}, fmt.Errorf("unsupported size profile %q (want S, M, or L)", size)
	}
}

// DiscoverHostToolchains finds non-/usr toolchain roots/binaries (Go GOROOT, uv, ruff)
// so bwrap jails can bind-mount them read-only without ever exposing host $HOME.
func DiscoverHostToolchains() (toolchainRO []string, extraBinDirs []string, goRoot string) {
	hostHome, _ := os.UserHomeDir()
	hostHome = filepath.Clean(hostHome)

	seenRO := make(map[string]bool)
	seenBin := make(map[string]bool)
	addRO := func(p string) {
		p = filepath.Clean(strings.TrimSpace(p))
		if p == "" || p == "/" || p == hostHome {
			return
		}
		if _, err := os.Stat(p); err != nil {
			return
		}
		if !seenRO[p] {
			seenRO[p] = true
			toolchainRO = append(toolchainRO, p)
		}
	}
	addBin := func(dir string) {
		dir = filepath.Clean(strings.TrimSpace(dir))
		if dir == "" || dir == "/" {
			return
		}
		if !seenBin[dir] {
			seenBin[dir] = true
			extraBinDirs = append(extraBinDirs, dir)
		}
	}

	// Discover real Go GOROOT (handles toolchain wrappers under ~/.local/bin/go).
	if goBin, err := exec.LookPath("go"); err == nil {
		out, err := exec.Command(goBin, "env", "GOROOT").Output()
		if err == nil {
			gr := filepath.Clean(strings.TrimSpace(string(out)))
			if gr != "" && gr != "/" && gr != hostHome {
				if fi, serr := os.Stat(filepath.Join(gr, "bin", "go")); serr == nil && !fi.IsDir() {
					goRoot = gr
					addRO(gr)
					addBin(filepath.Join(gr, "bin"))
				}
			}
		}
		if goRoot == "" {
			if realGo, rerr := filepath.EvalSymlinks(goBin); rerr == nil {
				addRO(realGo)
				addBin(filepath.Dir(realGo))
			}
		}
	}

	// Discover standalone CLI tools outside /usr by exact file path.
	for _, tool := range []string{"uv", "ruff", "pytest", "node", "pnpm", "corepack", "cargo", "rustc"} {
		lp, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		lp = filepath.Clean(lp)
		if isUnderBaseRO(lp) {
			continue
		}
		addRO(lp)
		addBin(filepath.Dir(lp))
		if realP, rerr := filepath.EvalSymlinks(lp); rerr == nil && realP != lp && !isUnderBaseRO(realP) {
			addRO(realP)
		}
	}
	return toolchainRO, extraBinDirs, goRoot
}

func isUnderBaseRO(p string) bool {
	for _, base := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64"} {
		if p == base || strings.HasPrefix(p, base+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// resolveWorkspacePath validates a workspace-relative C2 path and verifies that
// neither the target nor any existing ancestor symlink escapes e.workDirReal.
func (e *BwrapExecutor) resolveWorkspacePath(rel string, mustExist bool) (string, error) {
	s := strings.TrimSpace(rel)
	if s == "" || s == "." {
		return e.workDirReal, nil
	}
	if strings.ContainsRune(s, 0) || strings.ContainsRune(s, '\\') || filepath.IsAbs(s) || strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("%w: path %q must be workspace-relative", executor.ErrPathViolation, rel)
	}
	cleaned := path.Clean(s)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: path %q escapes workspace", executor.ErrPathViolation, rel)
	}
	candidate := filepath.Join(e.workDirReal, filepath.FromSlash(cleaned))

	// Check deepest existing ancestor against symlink escapes.
	cur := candidate
	var suffix []string
	for {
		realCur, err := filepath.EvalSymlinks(cur)
		if err == nil {
			if !isWithinDir(realCur, e.workDirReal) {
				return "", fmt.Errorf("%w: symlink escape at %q", executor.ErrPathViolation, rel)
			}
			// Re-append remaining non-existent segments.
			finalPath := realCur
			for i := len(suffix) - 1; i >= 0; i-- {
				finalPath = filepath.Join(finalPath, suffix[i])
			}
			if !isWithinDir(finalPath, e.workDirReal) {
				return "", fmt.Errorf("%w: resolved path %q escapes workspace", executor.ErrPathViolation, rel)
			}
			if mustExist && len(suffix) > 0 {
				return "", os.ErrNotExist
			}
			return finalPath, nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		if cur == e.workDirReal || cur == filepath.Dir(cur) {
			return "", fmt.Errorf("%w: workspace root missing", executor.ErrPathViolation)
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = filepath.Dir(cur)
	}
}

func isWithinDir(p, root string) bool {
	p = filepath.Clean(p)
	root = filepath.Clean(root)
	if p == root {
		return true
	}
	return strings.HasPrefix(p, root+string(filepath.Separator))
}

func (e *BwrapExecutor) Read(ctx context.Context, req executor.ReadReq) (executor.ReadResp, error) {
	if err := ctx.Err(); err != nil {
		return executor.ReadResp{}, err
	}
	if req.Offset < 0 {
		return executor.ReadResp{}, fmt.Errorf("read offset must be >= 0")
	}
	fullPath, err := e.resolveWorkspacePath(req.Path, true)
	if err != nil {
		return executor.ReadResp{}, err
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return executor.ReadResp{}, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return executor.ReadResp{}, err
	}
	if fi.IsDir() {
		return executor.ReadResp{}, fmt.Errorf("path %q is a directory", req.Path)
	}

	limit := req.Limit
	if limit <= 0 {
		limit = defaultReadLimitBytes
	}
	if req.Offset > 0 {
		if _, err := f.Seek(req.Offset, io.SeekStart); err != nil {
			return executor.ReadResp{}, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return executor.ReadResp{}, err
	}
	truncated := false
	if int64(len(data)) > limit {
		data = data[:limit]
		truncated = true
	} else if req.Offset+int64(len(data)) < fi.Size() {
		truncated = true
	}
	return executor.ReadResp{
		Data:      data,
		Size:      fi.Size(),
		Truncated: truncated,
		Mode:      uint32(fi.Mode().Perm()),
	}, nil
}

func (e *BwrapExecutor) Write(ctx context.Context, req executor.WriteReq) (executor.WriteResp, error) {
	if err := ctx.Err(); err != nil {
		return executor.WriteResp{}, err
	}
	fullPath, err := e.resolveWorkspacePath(req.Path, false)
	if err != nil {
		return executor.WriteResp{}, err
	}
	parent := filepath.Dir(fullPath)
	if req.CreateDirs {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return executor.WriteResp{}, err
		}
	}
	mode := os.FileMode(req.Mode)
	if mode == 0 {
		mode = 0o644
	}
	if err := atomicWriteFile(fullPath, req.Data, mode); err != nil {
		return executor.WriteResp{}, err
	}
	sum := sha256.Sum256(req.Data)
	return executor.WriteResp{
		BytesWritten: int64(len(req.Data)),
		SHA256:       hex.EncodeToString(sum[:]),
	}, nil
}

func (e *BwrapExecutor) Edit(ctx context.Context, req executor.EditReq) (executor.EditResp, error) {
	if err := ctx.Err(); err != nil {
		return executor.EditResp{}, err
	}
	if len(req.Edits) == 0 {
		return executor.EditResp{}, fmt.Errorf("edit requires at least one edit op")
	}
	fullPath, err := e.resolveWorkspacePath(req.Path, true)
	if err != nil {
		return executor.EditResp{}, err
	}
	fi, err := os.Stat(fullPath)
	if err != nil {
		return executor.EditResp{}, err
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return executor.EditResp{}, err
	}

	text := string(raw)
	replacements := 0
	for i, op := range req.Edits {
		if op.OldText == "" {
			return executor.EditResp{}, fmt.Errorf("edit[%d]: empty old_text", i)
		}
		cnt := strings.Count(text, op.OldText)
		if cnt == 0 {
			return executor.EditResp{}, fmt.Errorf("edit[%d]: old_text not found in %q", i, req.Path)
		}
		if op.ReplaceAll {
			text = strings.ReplaceAll(text, op.OldText, op.NewText)
			replacements += cnt
		} else {
			if cnt > 1 {
				return executor.EditResp{}, fmt.Errorf("edit[%d]: old_text matched %d times in %q (set replace_all to replace all)", i, cnt, req.Path)
			}
			text = strings.Replace(text, op.OldText, op.NewText, 1)
			replacements++
		}
	}

	out := []byte(text)
	if err := atomicWriteFile(fullPath, out, fi.Mode().Perm()); err != nil {
		return executor.EditResp{}, err
	}
	sum := sha256.Sum256(out)
	return executor.EditResp{
		Replacements: replacements,
		BytesWritten: int64(len(out)),
		SHA256:       hex.EncodeToString(sum[:]),
	}, nil
}

func (e *BwrapExecutor) Upload(ctx context.Context, req executor.UploadReq) (executor.UploadResp, error) {
	if err := ctx.Err(); err != nil {
		return executor.UploadResp{}, err
	}
	if req.IsBundle {
		return executor.UploadResp{}, fmt.Errorf("bwrap benchmark executor upload bundle: %w", executor.ErrNotSupported)
	}
	sum := sha256.Sum256(req.Data)
	gotSHA := hex.EncodeToString(sum[:])
	if req.SHA256 != "" && !strings.EqualFold(req.SHA256, gotSHA) {
		return executor.UploadResp{}, fmt.Errorf("upload sha256 mismatch: got %s want %s", gotSHA, req.SHA256)
	}
	wr, err := e.Write(ctx, executor.WriteReq{
		Path:       req.DestPath,
		Data:       req.Data,
		Mode:       req.Mode,
		CreateDirs: true,
	})
	if err != nil {
		return executor.UploadResp{}, err
	}
	return executor.UploadResp{
		DestPath:     req.DestPath,
		BytesWritten: wr.BytesWritten,
		SHA256:       wr.SHA256,
	}, nil
}

func (e *BwrapExecutor) Download(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error) {
	if err := ctx.Err(); err != nil {
		return executor.DownloadResp{}, err
	}
	if req.AsGitBundle {
		return executor.DownloadResp{}, fmt.Errorf("bwrap benchmark executor download git bundle: %w", executor.ErrNotSupported)
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultDownloadLimitBytes
	}
	ignore := make(map[string]bool, len(req.IgnoreDirs))
	for _, d := range req.IgnoreDirs {
		ignore[strings.Trim(d, "/")] = true
	}

	roots := req.Paths
	if len(roots) == 0 {
		roots = []string{"."}
	}

	var (
		entries   []executor.DownloadEntry
		total     int64
		truncated bool
	)
	for _, r := range roots {
		full, err := e.resolveWorkspacePath(r, true)
		if err != nil {
			return executor.DownloadResp{}, err
		}
		err = filepath.WalkDir(full, func(cur string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			rel, rerr := filepath.Rel(e.workDirReal, cur)
			if rerr != nil {
				return rerr
			}
			rel = filepath.ToSlash(rel)
			if rel == "." {
				return nil
			}
			if d.IsDir() {
				if ignore[d.Name()] || (!req.IncludeGitInternals && d.Name() == ".git") {
					return filepath.SkipDir
				}
				entries = append(entries, executor.DownloadEntry{Path: rel, Kind: "dir"})
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				target, _ := os.Readlink(cur)
				entries = append(entries, executor.DownloadEntry{
					Path:          rel,
					Kind:          "symlink",
					SymlinkTarget: target,
				})
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil {
				return ierr
			}
			if !info.Mode().IsRegular() {
				entries = append(entries, executor.DownloadEntry{Path: rel, Kind: "other"})
				return nil
			}
			if total+info.Size() > maxBytes {
				truncated = true
				return fs.SkipAll
			}
			data, rerr := os.ReadFile(cur)
			if rerr != nil {
				return rerr
			}
			total += int64(len(data))
			s := sha256.Sum256(data)
			entries = append(entries, executor.DownloadEntry{
				Path:   rel,
				Kind:   "file",
				Mode:   uint32(info.Mode().Perm()),
				Data:   data,
				SHA256: hex.EncodeToString(s[:]),
			})
			return nil
		})
		if err != nil && !errors.Is(err, fs.SkipAll) {
			return executor.DownloadResp{}, err
		}
		if truncated {
			break
		}
	}
	return executor.DownloadResp{
		Entries:   entries,
		Truncated: truncated,
	}, nil
}

func (e *BwrapExecutor) PTYAttach(_ context.Context, _ executor.PTYAttachReq) (executor.PTYStream, error) {
	return nil, fmt.Errorf("bwrap benchmark executor PTYAttach: %w", executor.ErrNotSupported)
}

func (e *BwrapExecutor) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	return e.ExecWithNetwork(ctx, req, e.network)
}

// ExecWithNetwork runs req inside the bwrap jail with an explicit NetworkSpec override
// (e.g. routing PH9 model_call traffic through the gateway EgressBroker while PH3-PH7
// route through the corpus mirror EgressBroker).
func (e *BwrapExecutor) ExecWithNetwork(ctx context.Context, req executor.ExecReq, netSpec sandbox.NetworkSpec) (executor.ExecResp, error) {
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return executor.ExecResp{}, fmt.Errorf("exec requires non-empty argv")
	}

	targetDir := e.workDir
	if strings.TrimSpace(req.Cwd) != "" && strings.TrimSpace(req.Cwd) != "." {
		resolved, err := e.resolveWorkspacePath(req.Cwd, true)
		if err != nil {
			return executor.ExecResp{}, err
		}
		targetDir = resolved
	}

	argv := req.Argv
	if targetDir != e.workDir {
		wrapped := make([]string, 0, 5+len(req.Argv))
		wrapped = append(wrapped, "/bin/sh", "-c", `cd "$1" && shift && exec "$@"`, "_", targetDir)
		wrapped = append(wrapped, req.Argv...)
		argv = wrapped
	}

	env := e.buildExecEnv(req.Env, netSpec)

	execCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	spec := sandbox.LaunchSpec{
		WorkDir:      e.workDir,
		HomeDir:      e.homeDir,
		ROPaths:      append([]string(nil), e.roPaths...),
		DeniedPaths:  append([]string(nil), e.deniedPaths...),
		ToolchainRO:  append([]string(nil), e.toolchainRO...),
		PrivateTmp:   true,
		Env:          env,
		Limits:       e.limits,
		Network:      netSpec,
		Seccomp:      sandbox.SeccompSpec{Enabled: true},
		MinIsolation: "I2",
	}
	if len(req.Stdin) > 0 {
		spec.Stdin = bytes.NewReader(req.Stdin)
	}

	handle, err := e.provider.Launch(execCtx, spec, argv)
	if err != nil {
		return executor.ExecResp{}, fmt.Errorf("bwrap launch %q: %w", req.Argv[0], err)
	}

	// Sample process-tree RSS and cgroup v2 memory.peak while the command runs.
	pid := handle.PID()
	stopSample := make(chan struct{})
	sampleDone := make(chan struct{})
	go func() {
		defer close(sampleDone)
		if pid <= 0 {
			return
		}
		sampleOnce := func() {
			if cgPeak := ReadCgroupMemoryPeakBytes(pid); cgPeak > 0 {
				e.recordGuestPeak(cgPeak)
			}
			if treeRSS := ReadProcessTreeRSSBytes(pid); treeRSS > 0 {
				e.recordGuestPeak(treeRSS)
			}
		}
		sampleOnce()
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopSample:
				sampleOnce()
				return
			case <-ticker.C:
				sampleOnce()
			}
		}
	}()

	waitStart := time.Now()
	res, waitErr := handle.Wait(execCtx)
	waitDur := time.Since(waitStart)
	close(stopSample)
	<-sampleDone

	if waitErr != nil {
		_ = handle.Terminate(context.Background())
		return executor.ExecResp{}, waitErr
	}

	capBytes := req.MaxOutputBytes
	if capBytes <= 0 {
		capBytes = executor.DefaultOutputCapBytes
	}
	stdout, truncOut := boundString(res.Stdout, capBytes)
	stderr, truncErr := boundString(res.Stderr, capBytes)
	dur := res.Duration
	if dur <= 0 {
		dur = waitDur
	}

	return executor.ExecResp{
		ExitCode:  res.ExitCode,
		Stdout:    stdout,
		Stderr:    stderr,
		Truncated: truncOut || truncErr,
		Duration:  dur,
	}, nil
}

func (e *BwrapExecutor) buildExecEnv(overrides map[string]string, netSpec sandbox.NetworkSpec) map[string]string {
	pathParts := make([]string, 0, len(e.extraBins)+3)
	pathParts = append(pathParts, e.extraBins...)
	pathParts = append(pathParts, "/usr/local/bin", "/usr/bin", "/bin")

	env := map[string]string{
		"PATH":        strings.Join(pathParts, ":"),
		"HOME":        e.homeDir,
		"TMPDIR":      "/tmp",
		"LANG":        "C.UTF-8",
		"LC_ALL":      "C.UTF-8",
		"GOTOOLCHAIN": "local",
	}
	if e.goRoot != "" {
		env["GOROOT"] = e.goRoot
	}
	if vcpus := e.limits.MaxCPUPercent / 100; vcpus > 0 {
		v := fmt.Sprintf("%d", vcpus)
		env["GOMAXPROCS"] = v
		env["CARGO_BUILD_JOBS"] = v
		env["RAYON_NUM_THREADS"] = v
		env["UV_CONCURRENCY"] = v
	}
	if strings.TrimSpace(netSpec.BrokerSocket) != "" {
		if pEnv, err := broker.ProxyEnv(netSpec.BrokerHost, netSpec.BrokerPort); err == nil {
			for k, v := range pEnv {
				env[k] = v
			}
		}
	}
	for k, v := range overrides {
		env[k] = v
	}
	return env
}

func boundString(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	res := boundedout.BoundOutputWithLimit(s, "", maxBytes)
	return res.Text, res.IsTruncated
}

func atomicWriteFile(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".bench-write-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
