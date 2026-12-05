package config

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Config holds global daemon, session, provider, and admission-control settings.
type Config struct {
	// Paths & Transport
	DataDir    string `toml:"data_dir"`
	SocketPath string `toml:"socket_path"`
	ListenAddr string `toml:"listen_addr"`

	// Web Security
	AuthToken    string   `toml:"auth_token"`
	TrustedCIDRs []string `toml:"trusted_cidrs"`
	AllowedHosts []string `toml:"allowed_hosts"`

	// Model & Provider Defaults
	Model        string `toml:"model"`
	Effort       string `toml:"effort"`
	GeminiAPIKey string `toml:"gemini_api_key"`
	GeminiBase   string `toml:"gemini_base_url"`

	// Prompt, Compaction & Lifecycle Defaults
	ReloadPrompt   bool   `toml:"reload_prompt"`
	MemoryFile     string `toml:"memory_file"`
	CompactMode    string `toml:"compact_mode"`    // "harness" | "native"
	CompactPercent int    `toml:"compact_percent"` // default 90
	CompactTokens  int    `toml:"compact_tokens"`  // default 500000
	ArchiveAfter   string `toml:"archive_after"`   // default "720h" (30d); "0" disables idle auto-archive

	// Admission Control & Loop Breakers
	ModelLimit            int     `toml:"model_limit"`             // default 8
	APIModelShare         int     `toml:"api_model_share"`         // default 5
	ToolLimit             int     `toml:"tool_limit"`              // default 16
	PerSessionConcurrency int     `toml:"per_session_concurrency"` // default 4
	APICreateLimitHourly  int     `toml:"api_create_limit"`        // default 20
	APIMessageLimitHourly int     `toml:"api_message_limit"`       // default 60
	DailyBudgetUSD        float64 `toml:"daily_budget_usd"`        // 0 = unlimited
}

// Default returns sane, safe-by-default TAWL configuration.
func Default() Config {
	home, _ := os.UserHomeDir()
	dataDir := os.Getenv("TAWL_HOME")
	if dataDir == "" {
		if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
			dataDir = filepath.Join(xdgData, "tawl")
		} else {
			dataDir = filepath.Join(home, ".local", "share", "tawl")
		}
	}

	sockPath := os.Getenv("TAWL_SOCKET")
	if sockPath == "" {
		if xdgRun := os.Getenv("XDG_RUNTIME_DIR"); xdgRun != "" {
			sockPath = filepath.Join(xdgRun, "tawl", "api.sock")
		} else {
			sockPath = filepath.Join(os.TempDir(), fmt.Sprintf("tawl-%d", os.Getuid()), "api.sock")
		}
	}

	apiKey := os.Getenv("GEMINI_API_KEY")
	if apiKey == "" {
		apiKey = os.Getenv("GOOGLE_API_KEY")
	}

	return Config{
		DataDir:               dataDir,
		SocketPath:            sockPath,
		ListenAddr:            "0.0.0.0:7070",
		AuthToken:             os.Getenv("TAWL_AUTH_TOKEN"),
		AllowedHosts:          []string{"localhost", "127.0.0.1", "::1"},
		Model:                 "gemini-4-neon",
		Effort:                "high",
		GeminiAPIKey:          apiKey,
		GeminiBase:            "https://generativelanguage.googleapis.com/v1beta",
		ReloadPrompt:          true,
		MemoryFile:            "MEMORY.md",
		CompactMode:           "harness",
		CompactPercent:        90,
		CompactTokens:         500000,
		ArchiveAfter:          "720h",
		ModelLimit:            8,
		APIModelShare:         5,
		ToolLimit:             16,
		PerSessionConcurrency: 4,
		APICreateLimitHourly:  20,
		APIMessageLimitHourly: 60,
		DailyBudgetUSD:        0,
	}
}

// DefaultConfigPath returns ~/.config/tawl/config.toml (or $TAWL_CONFIG).
func DefaultConfigPath() string {
	if p := os.Getenv("TAWL_CONFIG"); p != "" {
		return p
	}
	if xdgCfg := os.Getenv("XDG_CONFIG_HOME"); xdgCfg != "" {
		return filepath.Join(xdgCfg, "tawl", "config.toml")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "tawl", "config.toml")
}

// DefaultEnvPath returns ~/.config/tawl/env alongside DefaultConfigPath().
func DefaultEnvPath() string {
	return filepath.Join(filepath.Dir(DefaultConfigPath()), "env")
}

// ReadEnvFile reads KEY=VALUE pairs from path (ignoring # comments).
func ReadEnvFile(path string) map[string]string {
	out := make(map[string]string)
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// WebURLs returns user-friendly HTTP URLs for the configured ListenAddr (localhost + real LAN/VPN interfaces).
func (c Config) WebURLs() []string {
	host, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return []string{"http://" + c.ListenAddr}
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return []string{fmt.Sprintf("http://%s:%s", host, port)}
	}
	urls := []string{fmt.Sprintf("http://127.0.0.1:%s", port)}
	ifaces, err := net.Interfaces()
	if err != nil {
		return urls
	}
	seen := map[string]bool{"127.0.0.1": true}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "veth") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			s := ip4.String()
			if !seen[s] {
				seen[s] = true
				urls = append(urls, fmt.Sprintf("http://%s:%s", s, port))
			}
		}
	}
	return urls
}

// Load reads config from path (if it exists), layering over Default() and env overrides.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		path = DefaultConfigPath()
	}
	if _, err := os.Stat(path); err == nil {
		if _, err := toml.DecodeFile(path, &cfg); err != nil {
			return cfg, fmt.Errorf("decode config %s: %w", path, err)
		}
	}
	// Environment file (~/.config/tawl/env) fallback + process env overrides
	envMap := ReadEnvFile(filepath.Join(filepath.Dir(path), "env"))
	if cfg.GeminiAPIKey == "" {
		if v := envMap["GEMINI_API_KEY"]; v != "" {
			cfg.GeminiAPIKey = v
		} else if v := envMap["GOOGLE_API_KEY"]; v != "" {
			cfg.GeminiAPIKey = v
		}
	}
	if v := os.Getenv("GEMINI_API_KEY"); v != "" {
		cfg.GeminiAPIKey = v
	} else if v := os.Getenv("GOOGLE_API_KEY"); v != "" && cfg.GeminiAPIKey == "" {
		cfg.GeminiAPIKey = v
	}
	if v := os.Getenv("TAWL_SOCKET"); v != "" {
		cfg.SocketPath = v
	}
	if v := os.Getenv("TAWL_HOME"); v != "" {
		cfg.DataDir = v
	}
	if v := os.Getenv("TAWL_MODEL"); v != "" {
		cfg.Model = v
	}
	if v := os.Getenv("TAWL_AUTH_TOKEN"); v != "" {
		cfg.AuthToken = v
	}
	if v := os.Getenv("TAWL_DAILY_BUDGET_USD"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			cfg.DailyBudgetUSD = f
		}
	}
	cfg.Normalize()
	return cfg, nil
}

// Normalize clamps limits and ensures invariants (e.g. APIModelShare < ModelLimit).
func (c *Config) Normalize() {
	if c.ModelLimit < 1 {
		c.ModelLimit = 1
	}
	if c.APIModelShare < 1 {
		c.APIModelShare = 1
	}
	if c.APIModelShare >= c.ModelLimit && c.ModelLimit > 1 {
		c.APIModelShare = c.ModelLimit - 1
	}
	if c.ToolLimit < 1 {
		c.ToolLimit = 4
	}
	if c.PerSessionConcurrency < 1 {
		c.PerSessionConcurrency = 1
	}
	if c.CompactPercent < 10 || c.CompactPercent > 99 {
		c.CompactPercent = 90
	}
	if c.CompactTokens < 4096 {
		c.CompactTokens = 500000
	}
	if c.CompactMode != "native" {
		c.CompactMode = "harness"
	}
	if c.Effort == "" {
		c.Effort = "high"
	}
	if strings.TrimSpace(c.ArchiveAfter) == "" {
		c.ArchiveAfter = "720h"
	}
}

// ArchiveAfterDuration parses ArchiveAfter ("720h" -> 30d; "0" / "off" -> 0 disabled).
func (c Config) ArchiveAfterDuration() time.Duration {
	v := strings.TrimSpace(strings.ToLower(c.ArchiveAfter))
	if v == "" {
		return 720 * time.Hour
	}
	if v == "0" || v == "0s" || v == "0h" || v == "off" || v == "false" || v == "disabled" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 720 * time.Hour
	}
	return d
}

// SessionsDir returns <DataDir>/sessions.
func (c Config) SessionsDir() string {
	return filepath.Join(c.DataDir, "sessions")
}

// SessionDir returns <DataDir>/sessions/<id>.
func (c Config) SessionDir(id string) string {
	return filepath.Join(c.SessionsDir(), id)
}

// SessionDBPath returns <DataDir>/sessions/<id>/session.db.
func (c Config) SessionDBPath(id string) string {
	return filepath.Join(c.SessionDir(id), "session.db")
}

// WorktreesDir returns <DataDir>/worktrees.
func (c Config) WorktreesDir() string {
	return filepath.Join(c.DataDir, "worktrees")
}

// DaemonDBPath returns <DataDir>/daemon.db.
func (c Config) DaemonDBPath() string {
	return filepath.Join(c.DataDir, "daemon.db")
}
