package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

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
	GeminiAPIKey string `toml:"gemini_api_key"`
	GeminiBase   string `toml:"gemini_base_url"`

	// Prompt & Compaction Defaults
	ReloadPrompt   bool   `toml:"reload_prompt"`
	MemoryFile     string `toml:"memory_file"`
	CompactMode    string `toml:"compact_mode"`    // "harness" | "native"
	CompactPercent int    `toml:"compact_percent"` // default 90
	CompactTokens  int    `toml:"compact_tokens"`  // default 160000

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
		ListenAddr:            "127.0.0.1:7070",
		AuthToken:             os.Getenv("TAWL_AUTH_TOKEN"),
		AllowedHosts:          []string{"localhost", "127.0.0.1", "::1"},
		Model:                 "gemini-2.5-pro",
		GeminiAPIKey:          apiKey,
		GeminiBase:            "https://generativelanguage.googleapis.com/v1beta",
		ReloadPrompt:          true,
		MemoryFile:            "MEMORY.md",
		CompactMode:           "harness",
		CompactPercent:        90,
		CompactTokens:         160000,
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
	// Environment variable overrides take highest priority when set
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
		c.CompactTokens = 160000
	}
	if c.CompactMode != "native" {
		c.CompactMode = "harness"
	}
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
