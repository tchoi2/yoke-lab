package install

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/templates"
)

type Options struct {
	UserMode   bool
	ListenAddr string
	DryRun     bool
}

type DaemonBootInfo struct {
	Mode       string   // "systemd: yoke.service" | "background daemon"
	StartedNow bool     // true if EnsureDaemonRunning booted it this call
	UnitPath   string   // systemd unit path if active/installed
	WebURLs    []string // live clickable HTTP URLs
}

func canonicalBinaryPath() (string, error) {
	home, _ := os.UserHomeDir()
	if home != "" {
		preferred := filepath.Join(home, ".local", "bin", "yoke")
		if st, err := os.Stat(preferred); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return preferred, nil
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(exe)
}

func renderUnitBody(exe, home, envFile string, userMode bool) string {
	wantedBy := "multi-user.target"
	if userMode {
		wantedBy = "default.target"
	}
	pathEnv := fmt.Sprintf("%s/.local/go/bin:%s/miniforge3/envs/m/bin:%s/.local/bin:/usr/local/bin:/usr/bin:/bin", home, home, home)
	return fmt.Sprintf(`[Unit]
Description=YOKE: a harness of harnesses for coding agents (multi-session control plane)
After=network-online.target

[Service]
Type=simple
ExecStart=%s service-run
Restart=on-failure
RestartSec=3
KillMode=control-group
Environment="HOME=%s"
Environment="PATH=%s"
EnvironmentFile=-%s

[Install]
WantedBy=%s
`, exe, home, pathEnv, envFile, wantedBy)
}

func ensureConfigFile(cfg config.Config, cfgPath string) error {
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(cfgPath); err == nil {
		return nil
	}
	sample := fmt.Sprintf(`# YOKE Configuration
data_dir = %q
socket_path = %q
listen_addr = %q
model = %q
effort = %q

# Prompt, Compaction & Lifecycle (900k default for sessions/workers/subagents; CoS bot uses 500k)
reload_prompt = true
memory_file = "MEMORY.md"
compact_mode = "harness"
compact_percent = 90
compact_tokens = 900000
subagent_compact_tokens = 900000
archive_after = "720h"

# Server Capacity & Loop Breakers
model_limit = 8
api_model_share = 5
tool_limit = 16
per_session_concurrency = 4
api_create_limit = 20
api_message_limit = 60
daily_budget_usd = 0.0
`, cfg.DataDir, cfg.SocketPath, cfg.ListenAddr, cfg.Model, cfg.Effort)
	return os.WriteFile(cfgPath, []byte(sample), 0o600)
}

// SyncEnvSecrets persists provider API keys from caller env into ~/.config/yoke/env (0600)
// so systemd --user yoke.service automatically inherits keys exported in an interactive shell.
func SyncEnvSecrets() bool {
	envPath := config.DefaultEnvPath()
	existing := config.ReadEnvFile(envPath)
	updates := map[string]string{}
	for _, k := range []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "LOCAL_API_KEY"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" && existing[k] != v {
			updates[k] = v
		}
	}
	if len(updates) == 0 {
		return false
	}
	_ = config.SaveEnvSecrets(updates)
	return true
}

// Install scaffolds config.toml, directories, and yoke.service systemd unit.
// When DryRun is true, it performs zero filesystem or systemctl mutations.
func Install(opts Options) (string, error) {
	exe, err := canonicalBinaryPath()
	if err != nil {
		return "", err
	}
	home, _ := os.UserHomeDir()
	envPath := config.DefaultEnvPath()
	unitBody := renderUnitBody(exe, home, envPath, opts.UserMode)
	if opts.DryRun {
		return unitBody, nil
	}

	cfg := config.Default()
	if opts.ListenAddr != "" {
		cfg.ListenAddr = opts.ListenAddr
	}
	if err := os.MkdirAll(cfg.SessionsDir(), 0o700); err != nil {
		return "", err
	}
	if err := ensureConfigFile(cfg, config.DefaultConfigPath()); err != nil {
		return "", err
	}
	_ = templates.EnsureBuiltinTemplatesOnDisk()
	SyncEnvSecrets()

	var unitPath string
	if runtime.GOOS == "darwin" {
		plistBody := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.yoke.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>service-run</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, exe, filepath.Join(cfg.DataDir, "daemon.log"), filepath.Join(cfg.DataDir, "daemon.log"))
		unitPath = filepath.Join(home, "Library", "LaunchAgents", "io.yoke.daemon.plist")
		if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(unitPath, []byte(plistBody), 0o644); err != nil {
			return "", err
		}
		_ = exec.Command("launchctl", "unload", unitPath).Run()
		_ = exec.Command("launchctl", "load", "-w", unitPath).Run()
		return unitPath, nil
	}

	if opts.UserMode {
		unitPath = filepath.Join(home, ".config", "systemd", "user", "yoke.service")
	} else {
		unitPath = "/etc/systemd/system/yoke.service"
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(unitPath, []byte(unitBody), 0o644); err != nil {
		return "", err
	}

	if opts.UserMode {
		if u, uerr := user.Current(); uerr == nil && u.Username != "" {
			_ = exec.Command("loginctl", "enable-linger", u.Username).Run()
		}
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		_ = exec.Command("systemctl", "--user", "enable", "--now", "yoke.service").Run()
	} else {
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = exec.Command("systemctl", "enable", "--now", "yoke.service").Run()
	}
	return unitPath, nil
}

// Uninstall stops & removes the background service unit while preserving user sessions/bots unless purgeData is true.
func Uninstall(purgeData bool) error {
	home, _ := os.UserHomeDir()
	cfg := config.Default()

	if runtime.GOOS == "darwin" {
		plist := filepath.Join(home, "Library", "LaunchAgents", "io.yoke.daemon.plist")
		_ = exec.Command("launchctl", "unload", "-w", plist).Run()
		_ = os.Remove(plist)
	} else {
		_ = exec.Command("systemctl", "--user", "disable", "--now", "yoke.service").Run()
		_ = os.Remove(filepath.Join(home, ".config", "systemd", "user", "yoke.service"))
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	}
	_ = os.Remove(cfg.SocketPath)

	if purgeData {
		_ = os.RemoveAll(cfg.DataDir)
		_ = os.RemoveAll(filepath.Dir(config.DefaultConfigPath()))
	}
	return nil
}

func isCustomEnvOverride() bool {
	return os.Getenv("YOKE_SOCKET") != "" || os.Getenv("YOKE_HOME") != "" || os.Getenv("YOKE_CONFIG") != ""
}

func systemdUserAvailable() bool {
	if isCustomEnvOverride() {
		return false
	}
	cmd := exec.Command("systemctl", "--user", "show-environment")
	return cmd.Run() == nil
}

func systemdUnitActive() bool {
	if isCustomEnvOverride() {
		return false
	}
	out, err := exec.Command("systemctl", "--user", "is-active", "yoke.service").Output()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

// EnsureDaemonRunning ensures the YOKE control-plane daemon (systemd yoke.service + Web UI + schedules)
// is installed, running, and answering on api.sock, and seeds the default Chief-of-Staff bot if empty.
func EnsureDaemonRunning(ctx context.Context, cfg config.Config) (DaemonBootInfo, error) {
	SyncEnvSecrets()
	_ = os.MkdirAll(cfg.SessionsDir(), 0o700)
	_ = ensureConfigFile(cfg, config.DefaultConfigPath())
	_ = templates.EnsureBuiltinTemplatesOnDisk()

	home, _ := os.UserHomeDir()
	userUnitPath := filepath.Join(home, ".config", "systemd", "user", "yoke.service")

	cli := api.NewClient(cfg.SocketPath)
	pingCtx, cancelPing := context.WithTimeout(ctx, 500*time.Millisecond)
	st, pingErr := cli.Status(pingCtx)
	cancelPing()

	info := DaemonBootInfo{
		Mode:    "background daemon",
		WebURLs: cfg.WebURLs(),
	}

	if pingErr == nil {
		// Daemon is already up! Ensure systemd unit is installed if using standard user environment.
		if systemdUserAvailable() {
			if _, statErr := os.Stat(userUnitPath); os.IsNotExist(statErr) {
				if exe, err := canonicalBinaryPath(); err == nil {
					unitBody := renderUnitBody(exe, home, config.DefaultEnvPath(), true)
					_ = os.MkdirAll(filepath.Dir(userUnitPath), 0o755)
					_ = os.WriteFile(userUnitPath, []byte(unitBody), 0o644)
					_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
					_ = exec.Command("systemctl", "--user", "enable", "yoke.service").Run()
				}
			}
			if systemdUnitActive() {
				info.Mode = "systemd: yoke.service"
				info.UnitPath = userUnitPath
			}
		}
		if len(st.WebURLs) > 0 {
			info.WebURLs = st.WebURLs
		}
		ensureSeedSession(ctx, cli, cfg)
		return info, nil
	}

	// Daemon is not running yet — start via systemd --user yoke.service first!
	info.StartedNow = true
	startedSystemd := false
	if systemdUserAvailable() {
		if uPath, err := Install(Options{UserMode: true, ListenAddr: cfg.ListenAddr}); err == nil {
			info.UnitPath = uPath
			// Wait up to 3.5s for systemd unit to bring up api.sock
			deadline := time.Now().Add(3500 * time.Millisecond)
			for time.Now().Before(deadline) {
				pCtx, c := context.WithTimeout(ctx, 300*time.Millisecond)
				s, err := cli.Status(pCtx)
				c()
				if err == nil {
					startedSystemd = true
					info.Mode = "systemd: yoke.service"
					if len(s.WebURLs) > 0 {
						info.WebURLs = s.WebURLs
					}
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}

	// Fallback for non-systemd environments / isolated test overrides: spawn detached `yoke serve`
	if !startedSystemd {
		exe, err := os.Executable()
		if err != nil {
			return info, err
		}
		logPath := filepath.Join(cfg.DataDir, "daemon.log")
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return info, err
		}
		cmd := exec.Command(exe, "serve", "--listen", cfg.ListenAddr, "--socket", cfg.SocketPath)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			_ = logFile.Close()
			return info, fmt.Errorf("failed to start background yoke daemon: %w", err)
		}
		_ = cmd.Process.Release()
		_ = logFile.Close()

		deadline := time.Now().Add(5 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			pCtx, c := context.WithTimeout(ctx, 300*time.Millisecond)
			s, err := cli.Status(pCtx)
			c()
			if err == nil {
				ready = true
				if len(s.WebURLs) > 0 {
					info.WebURLs = s.WebURLs
				}
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !ready {
			return info, fmt.Errorf("timed out waiting for YOKE daemon socket %s (see %s)", cfg.SocketPath, logPath)
		}
	}

	ensureSeedSession(ctx, cli, cfg)
	return info, nil
}

func ensureSeedSession(ctx context.Context, cli *api.Client, cfg config.Config) {
	cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	list, err := cli.ListSessions(cCtx, true)
	if err != nil || len(list) > 0 {
		return
	}
	sendFirst := false
	if models, merr := cli.ListModels(cCtx); merr == nil {
		for _, m := range models {
			if m.Available {
				sendFirst = true
				break
			}
		}
	}
	_, _ = cli.CreateSession(cCtx, sessionmanager.CreateSessionReq{
		ID:               "cos",
		Title:            "Chief of Staff",
		Kind:             store.KindBot,
		Template:         "chief-of-staff",
		SendFirstMessage: sendFirst,
	})
}
