package install

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/tchoi2/tawl/internal/config"
)

type Options struct {
	UserMode   bool
	ListenAddr string
	DryRun     bool
}

// Install scaffolds config.toml, directories, and tawl.service systemd unit.
func Install(opts Options) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe, _ = filepath.Abs(exe)

	cfg := config.Default()
	if opts.ListenAddr != "" {
		cfg.ListenAddr = opts.ListenAddr
	}
	if err := os.MkdirAll(cfg.SessionsDir(), 0o700); err != nil {
		return "", err
	}

	cfgPath := config.DefaultConfigPath()
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return "", err
	}
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		sample := fmt.Sprintf(`# TAWL Configuration
data_dir = %q
socket_path = %q
listen_addr = %q
model = %q

# Prompt & Compaction
reload_prompt = true
memory_file = "MEMORY.md"
compact_mode = "harness"
compact_percent = 90
compact_tokens = 160000

# Server Capacity & Loop Breakers
model_limit = 8
api_model_share = 5
tool_limit = 16
per_session_concurrency = 4
api_create_limit = 20
api_message_limit = 60
daily_budget_usd = 0.0
`, cfg.DataDir, cfg.SocketPath, cfg.ListenAddr, cfg.Model)
		if err := os.WriteFile(cfgPath, []byte(sample), 0o600); err != nil {
			return "", err
		}
	}

	home, _ := os.UserHomeDir()
	var unitPath string
	if opts.UserMode {
		unitPath = filepath.Join(home, ".config", "systemd", "user", "tawl.service")
	} else {
		unitPath = "/etc/systemd/system/tawl.service"
	}

	unitBody := fmt.Sprintf(`[Unit]
Description=TAWL Agentic Workflow Loop & Multi-Session Control Plane
After=network-online.target

[Service]
Type=simple
ExecStart=%s service-run
Restart=on-failure
RestartSec=3
KillMode=control-group
Environment="HOME=%s"

[Install]
WantedBy=%s
`, exe, home, func() string {
		if opts.UserMode {
			return "default.target"
		}
		return "multi-user.target"
	}())

	if opts.DryRun {
		return unitBody, nil
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(unitPath, []byte(unitBody), 0o644); err != nil {
		return "", err
	}

	if opts.UserMode {
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		_ = exec.Command("systemctl", "--user", "enable", "--now", "tawl.service").Run()
	} else {
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = exec.Command("systemctl", "enable", "--now", "tawl.service").Run()
	}
	return unitPath, nil
}
