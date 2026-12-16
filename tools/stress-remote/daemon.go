package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/api"
)

// IsolatedDaemon manages a completely isolated yoke serve instance inside a
// temporary root directory so it never touches the user's live yoke.service,
// ~/.config/yoke, or ~/.local/share/yoke.
type IsolatedDaemon struct {
	RootDir       string
	HomeDir       string
	XDGConfigHome string
	XDGDataHome   string
	XDGRuntimeDir string
	DataDir       string
	SpecsDir      string
	RepoDir       string
	ConfigPath    string
	SocketPath    string
	IngestSock    string
	YokeBin       string
	DriverBin     string
	DriverName    string
	DriverEnvFrom []string
	LogPath       string

	mu      sync.Mutex
	cmd     *exec.Cmd
	logFile *os.File
	waitCh  chan error
}

type daemonConfigSpec struct {
	YokeBin                  string
	DriverBin                string
	DriverName               string
	DriverArgs               []string
	DriverEnv                map[string]string
	DriverEnvFrom            []string
	MinIsolation             string
	RequireAttestationSource string
	IdleTimeout              string
	MaxActive                int // optional [orchestrator] max_active (0 = daemon default)
	AllowLoopbackReplay      bool
	RemoteClaudeBinary       string
	DefaultClaudeVersion     string
	EgressProfile            string
	RealismMode              bool
	RealismHarness           string
	RealismModel             string
	RealismHarnessVersion    string
	RealismProviderBaseURL   string
}

func newIsolatedDaemon(rootDir string, spec daemonConfigSpec) (*IsolatedDaemon, error) {
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir root: %w", err)
	}
	homeDir := filepath.Join(rootDir, "home")
	xdgCfg := filepath.Join(rootDir, "xdg-config")
	xdgData := filepath.Join(rootDir, "xdg-data")
	xdgRun := filepath.Join(rootDir, "xdg-run")
	dataDir := filepath.Join(rootDir, "data")
	specsDir := filepath.Join(rootDir, "specs")
	repoDir := filepath.Join(rootDir, "repo")
	vpDir := filepath.Join(rootDir, "view-profiles")

	for _, d := range []string{homeDir, xdgCfg, xdgData, xdgRun, dataDir, specsDir, repoDir, vpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir %s: %w", d, err)
		}
	}

	// Build clean git test workspace repository (includes fake-claude JS package for replay mode).
	if err := initStressGitRepo(repoDir, !spec.RealismMode); err != nil {
		return nil, fmt.Errorf("init stress git repo: %w", err)
	}

	// Build clean git specs directory (required by Zone 1 remote dirty-spec guard).
	if err := initStressSpecsRepo(specsDir, spec); err != nil {
		return nil, fmt.Errorf("init stress specs repo: %w", err)
	}

	sockPath := filepath.Join(xdgRun, "api.sock")
	ingestSock := filepath.Join(xdgRun, "ingest.sock")
	cfgPath := filepath.Join(rootDir, "config.toml")
	cfgContent := renderIsolatedConfigTOML(dataDir, sockPath, ingestSock, specsDir, vpDir, spec)
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		return nil, fmt.Errorf("write config.toml: %w", err)
	}

	return &IsolatedDaemon{
		RootDir:       rootDir,
		HomeDir:       homeDir,
		XDGConfigHome: xdgCfg,
		XDGDataHome:   xdgData,
		XDGRuntimeDir: xdgRun,
		DataDir:       dataDir,
		SpecsDir:      specsDir,
		RepoDir:       repoDir,
		ConfigPath:    cfgPath,
		SocketPath:    sockPath,
		IngestSock:    ingestSock,
		YokeBin:       spec.YokeBin,
		DriverBin:     spec.DriverBin,
		DriverName:    spec.DriverName,
		DriverEnvFrom: append([]string(nil), spec.DriverEnvFrom...),
		LogPath:       filepath.Join(rootDir, "daemon.log"),
	}, nil
}

func initStressGitRepo(repoDir string, includeFakeHarness bool) error {
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# yoke stress test repo\n"), 0o644); err != nil {
		return err
	}
	if includeFakeHarness {
		if _, err := writeFakeClaudePackage(filepath.Join(repoDir, fakeClaudeRelDir)); err != nil {
			return err
		}
	}
	return gitInitAndCommit(repoDir, "initial stress workspace")
}

func initStressSpecsRepo(specsDir string, spec daemonConfigSpec) error {
	minIso := strings.TrimSpace(spec.MinIsolation)
	if minIso == "" {
		minIso = "I3"
	}

	replaySpec := fmt.Sprintf(`api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "stress-replay"
description = "Zero-spend Remote Mode B replay stress worker"

[execution]
harnesses = ["claude-code"]
default_model = "claude-sonnet-4-6"
min_isolation = %q
harness_version = %q
provider_base_url = "http://127.0.0.1:19999"
auth_mode = "api_key"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
`, minIso, fakeClaudeVersion)

	if err := os.WriteFile(filepath.Join(specsDir, "stress-replay.toml"), []byte(replaySpec), 0o644); err != nil {
		return err
	}

	if spec.RealismMode {
		harness := strings.TrimSpace(spec.RealismHarness)
		if harness == "" {
			harness = "claude-code"
		}
		model := strings.TrimSpace(spec.RealismModel)
		if model == "" {
			model = "claude-sonnet-4-6"
		}
		var extraLines strings.Builder
		if strings.TrimSpace(spec.EgressProfile) != "" {
			fmt.Fprintf(&extraLines, "egress = %q\n", strings.TrimSpace(spec.EgressProfile))
		}
		if strings.TrimSpace(spec.RealismHarnessVersion) != "" {
			fmt.Fprintf(&extraLines, "harness_version = %q\n", strings.TrimSpace(spec.RealismHarnessVersion))
		}
		if strings.TrimSpace(spec.RealismProviderBaseURL) != "" {
			fmt.Fprintf(&extraLines, "provider_base_url = %q\n", strings.TrimSpace(spec.RealismProviderBaseURL))
		}
		realismSpec := fmt.Sprintf(`api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "stress-realism"
description = "Remote Mode B real-model realism stress worker"

[execution]
harnesses = [%q]
default_model = %q
min_isolation = %q
%s
[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
`, harness, model, minIso, extraLines.String())

		if err := os.WriteFile(filepath.Join(specsDir, "stress-realism.toml"), []byte(realismSpec), 0o644); err != nil {
			return err
		}
	}

	return gitInitAndCommit(specsDir, "initial stress specs")
}

func gitInitAndCommit(dir, msg string) error {
	cmds := [][]string{
		{"git", "init", "-b", "main"},
		{"git", "config", "user.name", "yoke-stress"},
		{"git", "config", "user.email", "yoke-stress@example.invalid"},
		{"git", "add", "."},
		{"git", "commit", "-m", msg},
	}
	for _, argv := range cmds {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + dir,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_TERMINAL_PROMPT=0",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			// Fallback if git init -b is unsupported on older git.
			if len(argv) >= 2 && argv[1] == "init" {
				fallback := exec.Command("git", "init")
				fallback.Dir = dir
				fallback.Env = cmd.Env
				if fout, ferr := fallback.CombinedOutput(); ferr != nil {
					return fmt.Errorf("%v failed: %v: %s", argv, ferr, strings.TrimSpace(string(fout)))
				}
				continue
			}
			return fmt.Errorf("%v failed: %v: %s", argv, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func renderIsolatedConfigTOML(dataDir, sockPath, ingestSock, specsDir, vpDir string, spec daemonConfigSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "data_dir = %q\n", dataDir)
	fmt.Fprintf(&b, "socket_path = %q\n", sockPath)
	fmt.Fprintf(&b, "ingest_socket_path = %q\n", ingestSock)
	fmt.Fprintf(&b, "listen_addr = \"127.0.0.1:0\"\n")
	fmt.Fprintf(&b, "specs_dir = %q\n", specsDir)
	fmt.Fprintf(&b, "view_profiles_dir = %q\n", vpDir)
	fmt.Fprintf(&b, "archive_after = \"0\"\n")
	fmt.Fprintf(&b, "idle_close_after = \"30s\"\n")
	if spec.MaxActive > 0 {
		fmt.Fprintf(&b, "\n[orchestrator]\nmax_active = %d\n", spec.MaxActive)
	}
	fmt.Fprintf(&b, "\n[sandbox]\n")
	fmt.Fprintf(&b, "default_driver = %q\n", spec.DriverName)
	idle := strings.TrimSpace(spec.IdleTimeout)
	if idle == "" {
		idle = "4s"
	}
	fmt.Fprintf(&b, "idle_timeout = %q\n", idle)
	fmt.Fprintf(&b, "orphan_scan_interval = \"0\"\n")
	fmt.Fprintf(&b, "\n[[sandbox.drivers]]\n")
	fmt.Fprintf(&b, "name = %q\n", spec.DriverName)
	fmt.Fprintf(&b, "bin = %q\n", spec.DriverBin)
	if len(spec.DriverArgs) > 0 {
		quoted := make([]string, len(spec.DriverArgs))
		for i, a := range spec.DriverArgs {
			quoted[i] = fmt.Sprintf("%q", a)
		}
		fmt.Fprintf(&b, "args = [%s]\n", strings.Join(quoted, ", "))
	}
	minIso := strings.TrimSpace(spec.MinIsolation)
	if minIso == "" {
		minIso = "I3"
	}
	fmt.Fprintf(&b, "min_isolation = %q\n", minIso)
	if strings.TrimSpace(spec.RequireAttestationSource) != "" {
		fmt.Fprintf(&b, "require_attestation_source = %q\n", strings.TrimSpace(spec.RequireAttestationSource))
	}
	fmt.Fprintf(&b, "allow_unenforced_denied_paths = true\n")
	if spec.AllowLoopbackReplay {
		fmt.Fprintf(&b, "allow_loopback_replay = true\n")
	}
	if strings.TrimSpace(spec.RemoteClaudeBinary) != "" {
		fmt.Fprintf(&b, "remote_claude_binary = %q\n", strings.TrimSpace(spec.RemoteClaudeBinary))
	}
	if strings.TrimSpace(spec.DefaultClaudeVersion) != "" {
		fmt.Fprintf(&b, "default_claude_version = %q\n", strings.TrimSpace(spec.DefaultClaudeVersion))
	}
	if strings.TrimSpace(spec.EgressProfile) != "" {
		fmt.Fprintf(&b, "egress_profile = %q\n", strings.TrimSpace(spec.EgressProfile))
	}
	if len(spec.DriverEnvFrom) > 0 {
		quoted := make([]string, len(spec.DriverEnvFrom))
		for i, k := range spec.DriverEnvFrom {
			quoted[i] = fmt.Sprintf("%q", k)
		}
		fmt.Fprintf(&b, "env_from = [%s]\n", strings.Join(quoted, ", "))
	}
	if len(spec.DriverEnv) > 0 {
		fmt.Fprintf(&b, "\n[sandbox.drivers.env]\n")
		keys := make([]string, 0, len(spec.DriverEnv))
		for k := range spec.DriverEnv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%q = %q\n", k, spec.DriverEnv[k])
		}
	}
	return b.String()
}

func (d *IsolatedDaemon) isolatedEnv() []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + d.HomeDir,
		"XDG_CONFIG_HOME=" + d.XDGConfigHome,
		"XDG_DATA_HOME=" + d.XDGDataHome,
		"XDG_RUNTIME_DIR=" + d.XDGRuntimeDir,
		"YOKE_HOME=" + d.DataDir,
		"YOKE_CONFIG=" + d.ConfigPath,
		"YOKE_SOCKET=" + d.SocketPath,
		"YOKE_INGEST_SOCKET=" + d.IngestSock,
		"GIT_TERMINAL_PROMPT=0",
	}
	// Pass through only explicitly requested env_from variables (never reading secret files).
	seen := make(map[string]bool, len(d.DriverEnvFrom))
	for _, k := range d.DriverEnvFrom {
		k = strings.TrimSpace(k)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Start launches the isolated yoke serve daemon and waits until /v1/status responds
// with the configured remote driver ready.
func (d *IsolatedDaemon) Start(ctx context.Context) error {
	d.mu.Lock()
	if d.cmd != nil {
		d.mu.Unlock()
		return fmt.Errorf("isolated daemon already running")
	}
	logF, err := os.OpenFile(d.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		d.mu.Unlock()
		return fmt.Errorf("open daemon log: %w", err)
	}
	_, _ = fmt.Fprintf(logF, "\n=== starting isolated yoke serve at %s ===\n", time.Now().UTC().Format(time.RFC3339Nano))

	cmd := exec.Command(
		d.YokeBin,
		"serve",
		"--config", d.ConfigPath,
		"--listen", "127.0.0.1:0",
		"--socket", d.SocketPath,
		"--ingest-socket", d.IngestSock,
	)
	cmd.Dir = d.RootDir
	cmd.Env = d.isolatedEnv()
	cmd.Stdout = logF
	cmd.Stderr = logF
	if err := cmd.Start(); err != nil {
		_ = logF.Close()
		d.mu.Unlock()
		return fmt.Errorf("start isolated yoke serve: %w", err)
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()
	d.cmd = cmd
	d.logFile = logF
	d.waitCh = waitCh
	d.mu.Unlock()

	return d.waitReady(ctx)
}

func (d *IsolatedDaemon) waitReady(ctx context.Context) error {
	client := d.Client()
	deadline := time.Now().Add(45 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-d.waitChan():
			d.clearExited()
			return fmt.Errorf("isolated daemon exited during startup: %v (log tail: %s)", err, d.TailLog(2048))
		default:
		}
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		st, err := client.Status(probeCtx)
		cancel()
		if err == nil {
			foundDriver := false
			for _, drv := range st.SandboxDrivers {
				if drv.Name == d.DriverName {
					foundDriver = true
					if drv.State != "error" {
						return nil
					}
					lastErr = fmt.Errorf("driver %s state=%s err=%s", drv.Name, drv.State, drv.Error)
					if isAuthFailureMessage(strings.ToLower(drv.Error)) {
						return lastErr
					}
				}
			}
			if !foundDriver {
				lastErr = fmt.Errorf("daemon healthy but sandbox driver %q not reported yet", d.DriverName)
			}
		} else {
			lastErr = err
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for isolated daemon ready: %v (log tail: %s)", lastErr, d.TailLog(2048))
}

func (d *IsolatedDaemon) waitChan() <-chan error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.waitCh
}

func (d *IsolatedDaemon) clearExited() {
	d.mu.Lock()
	if d.logFile != nil {
		_ = d.logFile.Close()
		d.logFile = nil
	}
	d.cmd = nil
	d.waitCh = nil
	d.mu.Unlock()
}

// PID returns the live isolated daemon PID (0 if stopped).
func (d *IsolatedDaemon) PID() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cmd == nil || d.cmd.Process == nil {
		return 0
	}
	return d.cmd.Process.Pid
}

// DriverChildPID returns the PID of the driver subprocess spawned by this isolated daemon.
func (d *IsolatedDaemon) DriverChildPID() (int, bool) {
	pid := d.PID()
	if pid <= 0 {
		return 0, false
	}
	return findDirectChildPID(pid, filepath.Base(d.DriverBin))
}

// Client returns an *api.Client bound strictly to this isolated daemon's Unix socket.
func (d *IsolatedDaemon) Client() *api.Client {
	return api.NewClient(d.SocketPath)
}

// KillSIGKILL sends SIGKILL (kill -9) to the isolated daemon and waits for exit.
// Also reaps any orphaned direct driver child left behind by SIGKILL so it does not
// hold stale pipes across restart.
func (d *IsolatedDaemon) KillSIGKILL() error {
	d.mu.Lock()
	cmd := d.cmd
	waitCh := d.waitCh
	logF := d.logFile
	d.cmd = nil
	d.waitCh = nil
	d.logFile = nil
	d.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		return fmt.Errorf("sigkill daemon pid %d: %w", cmd.Process.Pid, err)
	}
	if waitCh != nil {
		select {
		case <-waitCh:
		case <-time.After(10 * time.Second):
		}
	}
	if logF != nil {
		_ = logF.Close()
	}
	return nil
}

// Stop gracefully terminates the isolated daemon with SIGTERM (escalating to SIGKILL).
func (d *IsolatedDaemon) Stop() {
	d.mu.Lock()
	cmd := d.cmd
	waitCh := d.waitCh
	logF := d.logFile
	d.cmd = nil
	d.waitCh = nil
	d.logFile = nil
	d.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		if waitCh != nil {
			select {
			case <-waitCh:
			case <-time.After(15 * time.Second):
				_ = cmd.Process.Signal(syscall.SIGKILL)
				<-waitCh
			}
		}
	}
	if logF != nil {
		_ = logF.Close()
	}
}

// TailLog returns the last maxBytes of the isolated daemon log.
func (d *IsolatedDaemon) TailLog(maxBytes int) string {
	raw, err := os.ReadFile(d.LogPath)
	if err != nil {
		return ""
	}
	if maxBytes > 0 && len(raw) > maxBytes {
		raw = raw[len(raw)-maxBytes:]
	}
	return strings.TrimSpace(string(bytes.TrimSpace(raw)))
}

func remoteClaudePathForConfig(location, remoteWorkDir, hostPkgScript string) string {
	if location == "host" {
		return hostPkgScript
	}
	wd := strings.TrimSpace(remoteWorkDir)
	if wd == "" {
		wd = "/workspace"
	}
	return path.Join(wd, fakeClaudeRelDir, fakeClaudeScriptName)
}
