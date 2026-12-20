package config

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// DefaultLocalAPIKey is the dummy key used for local OpenAI-compatible servers that
// do not check one. It is not a secret.
const DefaultLocalAPIKey = "local-ai-lab"

type ProviderConfig struct {
	Name           string `toml:"name" json:"name"` // e.g. "local", "openrouter", "groq"
	Kind           string `toml:"kind" json:"kind"` // "gemini" | "openai" | "anthropic"
	BaseURL        string `toml:"base_url" json:"base_url"`
	ModelsURL      string `toml:"models_url" json:"models_url,omitempty"` // optional custom catalog endpoint (default <base_url>/models)
	APIKey         string `toml:"api_key" json:"-"`
	APIKeyEnv      string `toml:"api_key_env" json:"api_key_env,omitempty"`
	Auth           string `toml:"auth" json:"auth,omitempty"` // optional for gemini: "" (x-goog-api-key) | "bearer"
	DiscoverModels *bool  `toml:"discover_models" json:"discover_models,omitempty"`
}

// ShouldDiscoverModels reports whether dynamic GET <base_url>/models discovery is enabled
// for this custom provider. Defaults to true for OpenAI-compatible providers (kind "" or "openai")
// unless explicitly disabled with discover_models = false.
func (p ProviderConfig) ShouldDiscoverModels() bool {
	kind := strings.ToLower(strings.TrimSpace(p.Kind))
	if kind != "" && kind != "openai" {
		return false
	}
	if p.DiscoverModels != nil {
		return *p.DiscoverModels
	}
	return true
}

type ModelConfig struct {
	ID               string   `toml:"id" json:"id"`
	Provider         string   `toml:"provider" json:"provider"`
	Label            string   `toml:"label" json:"label"`
	ContextWindow    int      `toml:"context_window" json:"context_window"`
	DefaultMaxOutput int      `toml:"default_max_output" json:"default_max_output"`
	Efforts          []string `toml:"efforts" json:"efforts"`
	DefaultEffort    string   `toml:"default_effort" json:"default_effort"`
}

type RemoteServer struct {
	Name     string `toml:"name"`
	URL      string `toml:"url"`
	TokenEnv string `toml:"token_env"`
}

func (r RemoteServer) Token() string {
	if r.TokenEnv != "" {
		if v := os.Getenv(r.TokenEnv); v != "" {
			return v
		}
	}
	return os.Getenv("YOKE_AUTH_TOKEN")
}

// Config holds global daemon, session, provider, and admission-control settings.
type Config struct {
	// Paths & Transport
	DataDir          string `toml:"data_dir"`
	SocketPath       string `toml:"socket_path"`
	IngestSocketPath string `toml:"ingest_socket_path"`
	ListenAddr       string `toml:"listen_addr"`
	SpecsDir         string `toml:"specs_dir"`
	ViewProfilesDir  string `toml:"view_profiles_dir"`

	// Remote control plane
	Server        string         `toml:"-"`
	RemoteServers []RemoteServer `toml:"remote_servers"`

	// Remote sandbox drivers (yoke.sandbox.driver/v1)
	Sandbox SandboxConfig `toml:"sandbox"`

	// Orchestrator wake-queue admission limits ([orchestrator])
	Orchestrator OrchestratorConfig `toml:"orchestrator"`

	// Web Security
	AuthToken    string   `toml:"auth_token"`
	TrustedCIDRs []string `toml:"trusted_cidrs"`
	AllowedHosts []string `toml:"allowed_hosts"`

	// Model & Provider Defaults
	Model           string           `toml:"model"`
	Effort          string           `toml:"effort"`
	GeminiAPIKey    string           `toml:"gemini_api_key"`
	GeminiBase      string           `toml:"gemini_base_url"`
	GeminiAuth      string           `toml:"gemini_auth"` // "" (x-goog-api-key) | "bearer"
	OpenAIAPIKey    string           `toml:"openai_api_key"`
	OpenAIBase      string           `toml:"openai_base_url"`
	AnthropicAPIKey string           `toml:"anthropic_api_key"`
	AnthropicBase   string           `toml:"anthropic_base_url"`
	LocalAPIKey     string           `toml:"local_api_key"`
	LocalBase       string           `toml:"local_base_url"`
	Providers       []ProviderConfig `toml:"providers"`
	Models          []ModelConfig    `toml:"models"`

	// Headless Antigravity CLI (agy) local OAuth & worker harness flexibility
	AgyUseHostOAuth      bool   `toml:"agy_use_host_oauth"`     // seed ~/.gemini/antigravity-cli OAuth token for local agy runs & enable agy/* models
	DefaultWorkerHarness string `toml:"default_worker_harness"` // "" | "yoke" | "agy" (default harness when session_create omits harness)

	// yoke-lab hardened multi-user vault & gateway extensions ([ailab])
	AILab AILabConfig `toml:"ailab"`

	// Prompt, Compaction & Lifecycle Defaults
	ReloadPrompt          bool   `toml:"reload_prompt"`
	MemoryFile            string `toml:"memory_file"`
	CompactMode           string `toml:"compact_mode"`            // "harness" | "native"
	CompactPercent        int    `toml:"compact_percent"`         // default 90
	CompactTokens         int    `toml:"compact_tokens"`          // default 900000 (900k for sessions/workers; CoS bot uses 500k)
	SubagentCompactTokens int    `toml:"subagent_compact_tokens"` // default 900000 (900k for in-session subagents)
	ArchiveAfter          string `toml:"archive_after"`           // default "720h" (30d); "0" disables idle auto-archive
	IdleCloseAfter        string `toml:"idle_close_after"`        // default "2m"; "0" disables lazy session.db close
	ExternalHeartbeatTTL  string `toml:"external_heartbeat_ttl"`  // default "5m"; "0" disables heartbeat TTL expiry

	// Admission Control & Loop Breakers
	ModelLimit            int     `toml:"model_limit"`             // default 8
	APIModelShare         int     `toml:"api_model_share"`         // default 5
	ToolLimit             int     `toml:"tool_limit"`              // default 16
	PerSessionConcurrency int     `toml:"per_session_concurrency"` // default 4
	APICreateLimitHourly  int     `toml:"api_create_limit"`        // default 20
	APIMessageLimitHourly int     `toml:"api_message_limit"`       // default 60
	DailyBudgetUSD        float64 `toml:"daily_budget_usd"`        // 0 = unlimited
	AllowUntrackedCost    bool    `toml:"allow_untracked_cost"`    // default false: refuse unknown-pricing models when any budget applies
}

// isIsolatedDataDir reports whether dataDir differs from the OS user's default
// XDG data directory (~/.local/share/yoke), e.g., when a daemon is launched with
// an isolated HOME, XDG_DATA_HOME, YOKE_HOME, or data_dir in config.toml.
// Isolated instances receive a deterministic per-dataDir socket subdir under the
// runtime dir so concurrent isolated daemons never steal each other's or the
// primary user daemon's socket.
func isIsolatedDataDir(dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	u, err := user.Current()
	if err != nil || strings.TrimSpace(u.HomeDir) == "" {
		return false
	}
	cleanData := filepath.Clean(dataDir)
	if absData, err := filepath.Abs(cleanData); err == nil {
		cleanData = absData
	}
	defaultDir := filepath.Clean(filepath.Join(u.HomeDir, ".local", "share", "yoke"))
	return cleanData != defaultDir
}

func defaultSocketPathForDataDir(dataDir string) string {
	baseSockDir := filepath.Join(os.TempDir(), fmt.Sprintf("yoke-%d", os.Getuid()))
	if xdgRun := os.Getenv("XDG_RUNTIME_DIR"); xdgRun != "" {
		baseSockDir = filepath.Join(xdgRun, "yoke")
	}
	if isIsolatedDataDir(dataDir) {
		cleanData := filepath.Clean(dataDir)
		if absData, err := filepath.Abs(cleanData); err == nil {
			cleanData = absData
		}
		sum := sha256.Sum256([]byte(cleanData))
		return filepath.Join(baseSockDir, "inst-"+hex.EncodeToString(sum[:6]), "api.sock")
	}
	return filepath.Join(baseSockDir, "api.sock")
}

// Default returns sane, safe-by-default YOKE configuration.
func Default() Config {
	home, _ := os.UserHomeDir()
	dataDir := strings.TrimSpace(os.Getenv("YOKE_HOME"))
	if dataDir == "" {
		if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
			dataDir = filepath.Join(xdgData, "yoke")
		} else {
			dataDir = filepath.Join(home, ".local", "share", "yoke")
		}
	}
	if dataDir != "" {
		if absData, err := filepath.Abs(dataDir); err == nil {
			dataDir = filepath.Clean(absData)
		}
	}

	sockPath := os.Getenv("YOKE_SOCKET")
	if sockPath == "" {
		sockPath = defaultSocketPathForDataDir(dataDir)
	}

	apiKey := os.Getenv("GEMINI_API_KEY")
	if apiKey == "" {
		apiKey = os.Getenv("GOOGLE_API_KEY")
	}

	return Config{
		DataDir:               dataDir,
		SocketPath:            sockPath,
		IngestSocketPath:      os.Getenv("YOKE_INGEST_SOCKET"),
		ListenAddr:            "0.0.0.0:7070",
		ViewProfilesDir:       DefaultViewProfilesDir(),
		AuthToken:             os.Getenv("YOKE_AUTH_TOKEN"),
		AllowedHosts:          []string{"localhost", "127.0.0.1", "::1"},
		Model:                 "gemini-4-neon",
		Effort:                "high",
		GeminiAPIKey:          apiKey,
		GeminiBase:            "https://generativelanguage.googleapis.com/v1beta",
		OpenAIAPIKey:          os.Getenv("OPENAI_API_KEY"),
		OpenAIBase:            "https://api.openai.com/v1",
		AnthropicAPIKey:       os.Getenv("ANTHROPIC_API_KEY"),
		AnthropicBase:         "https://api.anthropic.com",
		LocalAPIKey:           DefaultLocalAPIKey,
		LocalBase:             "http://127.0.0.1:8000/v1",
		ReloadPrompt:          true,
		MemoryFile:            "MEMORY.md",
		CompactMode:           "harness",
		CompactPercent:        90,
		CompactTokens:         900000,
		SubagentCompactTokens: 900000,
		ArchiveAfter:          "720h",
		IdleCloseAfter:        "2m",
		ExternalHeartbeatTTL:  "5m",
		ModelLimit:            8,
		APIModelShare:         5,
		ToolLimit:             16,
		PerSessionConcurrency: 4,
		APICreateLimitHourly:  20,
		APIMessageLimitHourly: 60,
		DailyBudgetUSD:        0,
		Sandbox: SandboxConfig{
			IdleTimeout: "15m",
		},
	}
}

// DefaultConfigPath returns ~/.config/yoke/config.toml (or $YOKE_CONFIG).
func DefaultConfigPath() string {
	if p := os.Getenv("YOKE_CONFIG"); p != "" {
		return p
	}
	if xdgCfg := os.Getenv("XDG_CONFIG_HOME"); xdgCfg != "" {
		return filepath.Join(xdgCfg, "yoke", "config.toml")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "yoke", "config.toml")
}

// DefaultEnvPath returns ~/.config/yoke/env alongside DefaultConfigPath().
func DefaultEnvPath() string {
	return filepath.Join(filepath.Dir(DefaultConfigPath()), "env")
}

// DefaultViewProfilesDir returns <configDir>/views (or $YOKE_VIEW_PROFILES_DIR).
func DefaultViewProfilesDir() string {
	if p := strings.TrimSpace(os.Getenv("YOKE_VIEW_PROFILES_DIR")); p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(DefaultConfigPath()), "views")
}

// SaveEnvSecrets merges non-empty secret key-value pairs into ~/.config/yoke/env (0600).
func SaveEnvSecrets(updates map[string]string) error {
	envPath := DefaultEnvPath()
	existing := ReadEnvFile(envPath)
	for k, v := range updates {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if v == "__CLEAR__" {
			delete(existing, k)
		} else if v != "" {
			existing[k] = v
		}
	}
	if err := os.MkdirAll(filepath.Dir(envPath), 0o700); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Managed by YOKE (0600)\n")
	for _, k := range []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "LOCAL_API_KEY"} {
		if v := existing[k]; v != "" {
			fmt.Fprintf(&b, "%s=%s\n", k, v)
		}
	}
	for k, v := range existing {
		switch k {
		case "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "LOCAL_API_KEY":
			continue
		default:
			if v != "" {
				fmt.Fprintf(&b, "%s=%s\n", k, v)
			}
		}
	}
	return os.WriteFile(envPath, []byte(b.String()), 0o600)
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
	} else if os.Getenv("YOKE_VIEW_PROFILES_DIR") == "" {
		cfg.ViewProfilesDir = filepath.Join(filepath.Dir(path), "views")
	}
	socketExplicit := strings.TrimSpace(os.Getenv("YOKE_SOCKET")) != ""
	ingestSocketExplicit := strings.TrimSpace(os.Getenv("YOKE_INGEST_SOCKET")) != ""
	if _, err := os.Stat(path); err == nil {
		md, err := toml.DecodeFile(path, &cfg)
		if err != nil {
			return cfg, fmt.Errorf("decode config %s: %w", path, err)
		}
		if md.IsDefined("socket_path") && strings.TrimSpace(cfg.SocketPath) != "" {
			socketExplicit = true
		}
		if md.IsDefined("ingest_socket_path") && strings.TrimSpace(cfg.IngestSocketPath) != "" {
			ingestSocketExplicit = true
		}
	}
	// Environment file (~/.config/yoke/env) fallback + process env overrides
	envMap := ReadEnvFile(filepath.Join(filepath.Dir(path), "env"))
	if cfg.GeminiAPIKey == "" {
		if v := envMap["GEMINI_API_KEY"]; v != "" {
			cfg.GeminiAPIKey = v
		} else if v := envMap["GOOGLE_API_KEY"]; v != "" {
			cfg.GeminiAPIKey = v
		}
	}
	if cfg.OpenAIAPIKey == "" {
		cfg.OpenAIAPIKey = envMap["OPENAI_API_KEY"]
	}
	if cfg.AnthropicAPIKey == "" {
		cfg.AnthropicAPIKey = envMap["ANTHROPIC_API_KEY"]
	}
	if v := envMap["LOCAL_API_KEY"]; v != "" {
		cfg.LocalAPIKey = v
	}

	if v := os.Getenv("GEMINI_API_KEY"); v != "" {
		cfg.GeminiAPIKey = v
	} else if v := os.Getenv("GOOGLE_API_KEY"); v != "" && cfg.GeminiAPIKey == "" {
		cfg.GeminiAPIKey = v
	}
	if v := os.Getenv("OPENAI_API_KEY"); v != "" {
		cfg.OpenAIAPIKey = v
	}
	if v := os.Getenv("ANTHROPIC_API_KEY"); v != "" {
		cfg.AnthropicAPIKey = v
	}
	if v := os.Getenv("LOCAL_API_KEY"); v != "" {
		cfg.LocalAPIKey = v
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("YOKE_AGY_USE_HOST_OAUTH"))); v != "" {
		cfg.AgyUseHostOAuth = v == "1" || v == "true" || v == "yes"
	}
	if v := strings.TrimSpace(os.Getenv("YOKE_DEFAULT_WORKER_HARNESS")); v != "" {
		cfg.DefaultWorkerHarness = v
	}
	for i := range cfg.Providers {
		p := &cfg.Providers[i]
		if p.APIKey == "" && p.APIKeyEnv != "" {
			if v := os.Getenv(p.APIKeyEnv); v != "" {
				p.APIKey = v
			} else if v := envMap[p.APIKeyEnv]; v != "" {
				p.APIKey = v
			}
		}
	}
	if v := os.Getenv("YOKE_SOCKET"); v != "" {
		cfg.SocketPath = v
		socketExplicit = true
	}
	if v := os.Getenv("YOKE_INGEST_SOCKET"); v != "" {
		cfg.IngestSocketPath = v
		ingestSocketExplicit = true
	}
	if v := strings.TrimSpace(os.Getenv("YOKE_HOME")); v != "" {
		cfg.DataDir = v
	}
	if rawDataDir := strings.TrimSpace(cfg.DataDir); rawDataDir != "" {
		absData, err := filepath.Abs(rawDataDir)
		if err != nil {
			return Config{}, fmt.Errorf("resolve data_dir %q: %w", cfg.DataDir, err)
		}
		cfg.DataDir = filepath.Clean(absData)
	}
	if !socketExplicit {
		cfg.SocketPath = defaultSocketPathForDataDir(cfg.DataDir)
		if !ingestSocketExplicit {
			cfg.IngestSocketPath = ""
		}
	}
	if v := os.Getenv("YOKE_SPECS_DIR"); v != "" {
		cfg.SpecsDir = v
	}
	if v := os.Getenv("YOKE_VIEW_PROFILES_DIR"); v != "" {
		cfg.ViewProfilesDir = v
	}
	if v := os.Getenv("YOKE_MODEL"); v != "" {
		cfg.Model = v
	}
	if v := os.Getenv("YOKE_AUTH_TOKEN"); v != "" {
		cfg.AuthToken = v
	}
	if v := strings.TrimSpace(os.Getenv("YOKE_AUTH_TOKEN_FILE")); v != "" {
		tok, err := ReadAuthTokenFile(v)
		if err != nil {
			return Config{}, err
		}
		cfg.AuthToken = tok
	}
	if v := os.Getenv("YOKE_SERVER"); v != "" {
		cfg.Server = v
	}
	if v := os.Getenv("YOKE_DAILY_BUDGET_USD"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			cfg.DailyBudgetUSD = f
		}
	}
	if v := strings.TrimSpace(os.Getenv("YOKE_ALLOW_UNTRACKED_COST")); v != "" {
		switch strings.ToLower(v) {
		case "1", "true", "yes":
			cfg.AllowUntrackedCost = true
		case "0", "false", "no":
			cfg.AllowUntrackedCost = false
		}
	}
	cfg.Normalize()
	return cfg, nil
}

// Normalize clamps limits and ensures invariants (e.g. APIModelShare < ModelLimit).
func (c *Config) Normalize() {
	if rawDataDir := strings.TrimSpace(c.DataDir); rawDataDir != "" {
		if absData, err := filepath.Abs(rawDataDir); err == nil {
			c.DataDir = filepath.Clean(absData)
		}
	}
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
		c.CompactTokens = 900000
	}
	if c.SubagentCompactTokens < 4096 {
		c.SubagentCompactTokens = 900000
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
	if strings.TrimSpace(c.IdleCloseAfter) == "" {
		c.IdleCloseAfter = "2m"
	}
	if strings.TrimSpace(c.ExternalHeartbeatTTL) == "" {
		c.ExternalHeartbeatTTL = "5m"
	}
	if strings.TrimSpace(c.ViewProfilesDir) == "" {
		c.ViewProfilesDir = DefaultViewProfilesDir()
	}
	if strings.TrimSpace(c.IngestSocketPath) == "" && strings.TrimSpace(c.SocketPath) != "" {
		c.IngestSocketPath = filepath.Join(filepath.Dir(c.SocketPath), "ingest.sock")
	}
	if strings.TrimSpace(c.Sandbox.IdleTimeout) == "" {
		c.Sandbox.IdleTimeout = "15m"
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

// IdleCloseAfterDuration parses IdleCloseAfter ("2m" default; "0" / "off" -> 0 disabled).
func (c Config) IdleCloseAfterDuration() time.Duration {
	v := strings.TrimSpace(strings.ToLower(c.IdleCloseAfter))
	if v == "" {
		return 2 * time.Minute
	}
	if v == "0" || v == "0s" || v == "0m" || v == "off" || v == "false" || v == "disabled" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 2 * time.Minute
	}
	return d
}

// ExternalHeartbeatTTLDuration parses ExternalHeartbeatTTL ("5m" default; "0" / "off" -> 0 disables TTL expiry).
func (c Config) ExternalHeartbeatTTLDuration() time.Duration {
	v := strings.TrimSpace(strings.ToLower(c.ExternalHeartbeatTTL))
	if v == "" {
		return 5 * time.Minute
	}
	if v == "0" || v == "0s" || v == "0m" || v == "off" || v == "false" || v == "disabled" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 5 * time.Minute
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

// DefaultSandboxIdleTimeout is the default idle timeout before an idle remote sandbox
// transitions to sleeping (after a verified Zone 1 snapshot).
const DefaultSandboxIdleTimeout = 15 * time.Minute

// DefaultSandboxOrphanScanInterval is the default cadence for the leader-only
// leftover-sandbox cleanup scan.
const DefaultSandboxOrphanScanInterval = 10 * time.Minute

// DefaultSandboxOrphanGracePeriod is the default minimum sandbox age before an
// unreferenced own-run sandbox may be reaped (protects in-flight creates).
// Operators configuring a custom orphan_grace_period should keep it strictly
// greater than the remote driver's sandbox create/ready timeout.
const DefaultSandboxOrphanGracePeriod = 15 * time.Minute

// SandboxConfig configures vendor-neutral out-of-process remote sandbox drivers
// speaking yoke.sandbox.driver/v1.
type SandboxConfig struct {
	// Require selects how the daemon treats the local I2 bwrap jail: "auto"
	// (default), "bwrap" or "none". See SandboxRequireMode.
	Require            string                `toml:"require"`
	DefaultDriver      string                `toml:"default_driver"`
	DefaultSpec        string                `toml:"default_spec"`
	IdleTimeout        string                `toml:"idle_timeout"`
	OrphanScanInterval string                `toml:"orphan_scan_interval"`
	OrphanGracePeriod  string                `toml:"orphan_grace_period"`
	Drivers            []SandboxDriverConfig `toml:"drivers"`
	// Sleep configures driver-side sleep tiers for idle remote sandboxes. The zero
	// value (tiers = []) keeps today's destroy-on-sleep behaviour exactly.
	Sleep SandboxSleepConfig `toml:"sleep"`
}

// SandboxSleepConfig is the [sandbox.sleep] table. Tiers lists the sleep tiers
// Zone 1 may ask a driver to suspend into, highest first: ["hot"], ["cold"] or the
// ladder ["hot", "cold"]. ResumeTimeout bounds every tiered resume and is required
// when Tiers is non-empty. AllowFSCKRecovery permits a single opt-in
// unclean-shutdown repair retry when a driver returns STATE_UNCLEAN and advertises
// fsck_recovery; unset (nil) defaults to true. No default duration or budget is
// invented: every key a configured tier needs is required and validation fails
// closed.
type SandboxSleepConfig struct {
	Tiers             []string `toml:"tiers"`
	ResumeTimeout     string   `toml:"resume_timeout"`
	AllowFSCKRecovery *bool    `toml:"allow_fsck_recovery,omitempty"`

	// ColdAfter (T3) is how long a sandbox stays in the tier above cold before the
	// ladder demotes it to cold. Required when cold follows another tier.
	ColdAfter string `toml:"cold_after"`
	// WarmAfter (T2) is reserved for the warm tier and rejected until it is supported.
	WarmAfter string `toml:"warm_after"`
	// HotMaxBytesPerNode caps the memory held by hot sandboxes per placement key
	// (size string such as "16GiB"). It is enforced only when the driver advertises
	// both reports_held_cost and reports_placement.
	HotMaxBytesPerNode string `toml:"hot_max_bytes_per_node"`
	// HotMaxPerNode caps the number of hot sandboxes per placement key. It is the
	// only cap enforced for a driver that does not report placement or held cost.
	HotMaxPerNode int `toml:"hot_max_per_node"`
	// AdvertMaxAge ignores a handshake advert older than this for UI and policy.
	AdvertMaxAge string `toml:"advert_max_age"`
	// DemoteTimeout bounds one yoke-initiated demotion RPC. Required whenever a
	// demotion can be sent (hot and cold both configured).
	DemoteTimeout string `toml:"demote_timeout"`
}

// Enabled reports whether any sleep tier is configured.
func (c SandboxSleepConfig) Enabled() bool { return len(c.Tiers) > 0 }

func (c SandboxSleepConfig) hasTier(t string) bool {
	for _, x := range c.Tiers {
		if x == t {
			return true
		}
	}
	return false
}

// AllowFSCKRecoveryEnabled reports whether opt-in unclean-shutdown repair is
// allowed (proposal I4). Nil (unset) defaults to true.
func (c SandboxSleepConfig) AllowFSCKRecoveryEnabled() bool {
	if c.AllowFSCKRecovery == nil {
		return true
	}
	return *c.AllowFSCKRecovery
}

// ResumeTimeoutDuration parses ResumeTimeout. It returns 0 when sleep tiers are
// disabled and an error when they are enabled and the value is missing or not a
// positive duration.
func (c SandboxSleepConfig) ResumeTimeoutDuration() (time.Duration, error) {
	v := strings.TrimSpace(c.ResumeTimeout)
	if v == "" {
		if c.Enabled() {
			return 0, fmt.Errorf("sandbox.sleep.resume_timeout is required when sandbox.sleep.tiers is non-empty")
		}
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("sandbox.sleep.resume_timeout %q: %w", c.ResumeTimeout, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("sandbox.sleep.resume_timeout %q must be a positive duration", c.ResumeTimeout)
	}
	return d, nil
}

// optionalSleepDuration parses an optional positive duration key. It returns 0
// for an empty value and an error naming the key otherwise.
func optionalSleepDuration(key, v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("sandbox.sleep.%s %q: %w", key, v, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("sandbox.sleep.%s %q must be a positive duration", key, v)
	}
	return d, nil
}

// ColdAfterDuration parses ColdAfter (0 when unset).
func (c SandboxSleepConfig) ColdAfterDuration() (time.Duration, error) {
	return optionalSleepDuration("cold_after", c.ColdAfter)
}

// AdvertMaxAgeDuration parses AdvertMaxAge (0 when unset).
func (c SandboxSleepConfig) AdvertMaxAgeDuration() (time.Duration, error) {
	return optionalSleepDuration("advert_max_age", c.AdvertMaxAge)
}

// DemoteTimeoutDuration parses DemoteTimeout (0 when unset).
func (c SandboxSleepConfig) DemoteTimeoutDuration() (time.Duration, error) {
	return optionalSleepDuration("demote_timeout", c.DemoteTimeout)
}

// HotMaxBytes parses HotMaxBytesPerNode (0 when unset).
func (c SandboxSleepConfig) HotMaxBytes() (int64, error) {
	v := strings.TrimSpace(c.HotMaxBytesPerNode)
	if v == "" {
		return 0, nil
	}
	n, err := ParseByteSize(v)
	if err != nil {
		return 0, fmt.Errorf("sandbox.sleep.hot_max_bytes_per_node %q: %w", v, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("sandbox.sleep.hot_max_bytes_per_node %q must be positive", v)
	}
	return n, nil
}

// ParseByteSize parses a size string such as "16GiB", "512MiB" or "1073741824".
// Binary suffixes (KiB, MiB, GiB, TiB) and decimal suffixes (KB, MB, GB, TB) are
// accepted; a bare integer is bytes.
func ParseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	units := []struct {
		suffix string
		mult   int64
	}{
		{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40},
		{"KB", 1000}, {"MB", 1000 * 1000}, {"GB", 1000 * 1000 * 1000}, {"TB", 1000 * 1000 * 1000 * 1000},
		{"B", 1},
	}
	mult := int64(1)
	num := s
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			mult = u.mult
			num = strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			break
		}
	}
	if num == "" {
		return 0, fmt.Errorf("missing number in size %q", s)
	}
	var n int64
	for _, r := range num {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("size %q must be a whole number with an optional unit (B, KiB, MiB, GiB, TiB)", s)
		}
		if n > (1<<62)/10 {
			return 0, fmt.Errorf("size %q is too large", s)
		}
		n = n*10 + int64(r-'0')
	}
	if n > (1<<62)/mult {
		return 0, fmt.Errorf("size %q is too large", s)
	}
	return n * mult, nil
}

// supportedSleepTiers are the tiers this release can drive end to end. "warm"
// is a known protocol tier but has no Zone 1 support yet (single-use restore and
// clock verification), so configuring it fails closed.
var supportedSleepTiers = map[string]bool{
	sandboxdriver.SleepTierHot:  true,
	sandboxdriver.SleepTierCold: true,
}

// validateSleepTierList checks one configured tier list: known, supported,
// unique, non-blank entries. field names the key in error messages.
func validateSleepTierList(field string, tiers []string) error {
	seen := make(map[string]bool, len(tiers))
	for _, raw := range tiers {
		t := strings.TrimSpace(raw)
		if t != raw || t == "" {
			return fmt.Errorf("%s: tier %q must be a non-blank lowercase tier name without surrounding spaces", field, raw)
		}
		if !sandboxdriver.IsValidSleepTier(t) {
			return fmt.Errorf("%s: unknown sleep tier %q (expected %q or %q)", field, t, sandboxdriver.SleepTierHot, sandboxdriver.SleepTierCold)
		}
		if !supportedSleepTiers[t] {
			return fmt.Errorf("%s: sleep tier %q is not supported by this release (supported: %q, %q)", field, t, sandboxdriver.SleepTierHot, sandboxdriver.SleepTierCold)
		}
		if seen[t] {
			return fmt.Errorf("%s: duplicate sleep tier %q", field, t)
		}
		seen[t] = true
	}
	return nil
}

// Validate checks [sandbox.sleep] fail closed.
func (c SandboxSleepConfig) Validate() error {
	if err := validateSleepTierList("sandbox.sleep.tiers", c.Tiers); err != nil {
		return err
	}
	for i := 1; i < len(c.Tiers); i++ {
		if sandboxdriver.SleepTierRank(c.Tiers[i]) >= sandboxdriver.SleepTierRank(c.Tiers[i-1]) {
			return fmt.Errorf("sandbox.sleep.tiers: tiers must be listed highest first (hot, then cold), got %v", c.Tiers)
		}
	}
	if _, err := c.ResumeTimeoutDuration(); err != nil {
		return err
	}
	coldAfter, err := c.ColdAfterDuration()
	if err != nil {
		return err
	}
	if _, err := c.AdvertMaxAgeDuration(); err != nil {
		return err
	}
	demoteTimeout, err := c.DemoteTimeoutDuration()
	if err != nil {
		return err
	}
	hotBytes, err := c.HotMaxBytes()
	if err != nil {
		return err
	}
	if c.HotMaxPerNode < 0 {
		return fmt.Errorf("sandbox.sleep.hot_max_per_node %d must not be negative", c.HotMaxPerNode)
	}
	if strings.TrimSpace(c.WarmAfter) != "" {
		return fmt.Errorf("sandbox.sleep.warm_after is not supported by this release (the warm tier is not available)")
	}
	hasHot, hasCold := c.hasTier(sandboxdriver.SleepTierHot), c.hasTier(sandboxdriver.SleepTierCold)
	if hasHot && hotBytes == 0 && c.HotMaxPerNode == 0 {
		return fmt.Errorf("sandbox.sleep.tiers contains %q: set sandbox.sleep.hot_max_bytes_per_node or sandbox.sleep.hot_max_per_node (hot memory must be bounded)", sandboxdriver.SleepTierHot)
	}
	if !hasHot && (hotBytes != 0 || c.HotMaxPerNode != 0) {
		return fmt.Errorf("sandbox.sleep.hot_max_bytes_per_node and hot_max_per_node require %q in sandbox.sleep.tiers", sandboxdriver.SleepTierHot)
	}
	if hasHot && hasCold {
		if coldAfter == 0 {
			return fmt.Errorf("sandbox.sleep.cold_after is required when %q follows %q", sandboxdriver.SleepTierCold, sandboxdriver.SleepTierHot)
		}
		if demoteTimeout == 0 {
			return fmt.Errorf("sandbox.sleep.demote_timeout is required when a demotion can be sent (tiers %v)", c.Tiers)
		}
	} else {
		if coldAfter != 0 {
			return fmt.Errorf("sandbox.sleep.cold_after requires both %q and %q in sandbox.sleep.tiers", sandboxdriver.SleepTierHot, sandboxdriver.SleepTierCold)
		}
		if demoteTimeout != 0 {
			return fmt.Errorf("sandbox.sleep.demote_timeout requires both %q and %q in sandbox.sleep.tiers", sandboxdriver.SleepTierHot, sandboxdriver.SleepTierCold)
		}
	}
	if !c.Enabled() && strings.TrimSpace(c.AdvertMaxAge) != "" {
		return fmt.Errorf("sandbox.sleep.advert_max_age requires sandbox.sleep.tiers")
	}
	return nil
}

// SandboxDriverConfig defines a single [[sandbox.drivers]] entry mapping cleanly
// to internal/sandbox/remote.Config.
type SandboxDriverConfig struct {
	Name                            string            `toml:"name"`
	Bin                             string            `toml:"bin"`
	Args                            []string          `toml:"args"`
	Dir                             string            `toml:"dir"`
	Env                             map[string]string `toml:"env"`
	EnvFrom                         []string          `toml:"env_from"`
	MinIsolation                    string            `toml:"min_isolation"`
	RequireAttestationSource        string            `toml:"require_attestation_source"`
	AllowDelegatedEgressCredentials bool              `toml:"allow_delegated_egress_credentials"`
	// AllowUnenforcedDeniedPaths explicitly opts this driver into spawning agents whose
	// compiled policy contains denied_paths even when the driver does not advertise
	// capabilities.path_policy="enforced" (remote bash cannot enforce denied_paths in-sandbox;
	// Zone 1's Layer 4 pre-promote diff gate remains authoritative for writes on promote).
	AllowUnenforcedDeniedPaths bool `toml:"allow_unenforced_denied_paths"`
	// AllowLoopbackReplay permits remote Mode B without an egress_profile ONLY when
	// the agent's provider_base_url points strictly to an in-sandbox loopback HTTP server
	// (e.g. http://127.0.0.1:<port>) for credential-free scripted replay proofs/tests.
	AllowLoopbackReplay    bool     `toml:"allow_loopback_replay"`
	RemoteClaudeBinary     string   `toml:"remote_claude_binary"`
	DefaultClaudeVersion   string   `toml:"default_claude_version"`
	RemoteOpencodeBinary   string   `toml:"remote_opencode_binary"`
	DefaultOpencodeVersion string   `toml:"default_opencode_version"`
	RemoteAgyBinary        string   `toml:"remote_agy_binary"`
	DefaultAgyVersion      string   `toml:"default_agy_version"`
	AgyInstallURL          string   `toml:"agy_install_url"`
	AgyInstallSHA512       string   `toml:"agy_install_sha512"`
	AgyGatewayURL          string   `toml:"agy_gateway_url"`
	AgyGatewayWireProtocol string   `toml:"agy_gateway_wire_protocol"`
	AgyGatewayModels       []string `toml:"agy_gateway_models"`
	EgressProfile          string   `toml:"egress_profile"`
	KeepaliveInterval      string   `toml:"keepalive_interval"`
	KeepaliveTimeout       string   `toml:"keepalive_timeout"`
	MaxMissedKeepalives    int      `toml:"max_missed_keepalives"`
	PollInterval           string   `toml:"poll_interval"`
	StatusTimeout          string   `toml:"status_timeout"`
	RejectSecretEnv        bool     `toml:"reject_secret_env"`
	// SleepTiers optionally narrows [sandbox.sleep].tiers for this driver. Nil or
	// empty means "use the global list"; a non-empty list must be a subset of it.
	SleepTiers []string `toml:"sleep_tiers"`
}

// EffectiveSleepTiers returns the configured sleep tiers for this driver: the
// global list narrowed by the driver's own list when one is set. It does not
// consult the driver's handshake; Zone 1 intersects with that at use time.
func (d SandboxDriverConfig) EffectiveSleepTiers(global SandboxSleepConfig) []string {
	if len(global.Tiers) == 0 {
		return nil
	}
	if len(d.SleepTiers) == 0 {
		return append([]string(nil), global.Tiers...)
	}
	allowed := make(map[string]bool, len(d.SleepTiers))
	for _, t := range d.SleepTiers {
		allowed[t] = true
	}
	var out []string
	for _, t := range global.Tiers {
		if allowed[t] {
			out = append(out, t)
		}
	}
	return out
}

// EffectiveMinIsolation returns the driver's normalized minimum isolation level,
// defaulting to "I3" when unset.
func (d SandboxDriverConfig) EffectiveMinIsolation() string {
	v := strings.ToUpper(strings.TrimSpace(d.MinIsolation))
	if v == "" {
		return "I3"
	}
	return v
}

// Valid [sandbox] require values.
const (
	// SandboxRequireAuto enforces the local I2 bwrap jail when the host supports it,
	// falls back to advisory I1 only on a deterministic "unsupported" result, and
	// never downgrades on a transient probe failure (default).
	SandboxRequireAuto = "auto"
	// SandboxRequireBwrap never downgrades to I1: jailed launches refuse fail-closed
	// until the host prerequisites are verified.
	SandboxRequireBwrap = "bwrap"
	// SandboxRequireNone explicitly selects advisory I1 (no local jail enforcement).
	SandboxRequireNone = "none"
)

// SandboxRequireMode returns the normalized [sandbox] require value ("auto" when
// unset). Unknown values fail closed with an error rather than defaulting.
func (s SandboxConfig) SandboxRequireMode() (string, error) {
	v := strings.ToLower(strings.TrimSpace(s.Require))
	switch v {
	case "", SandboxRequireAuto:
		return SandboxRequireAuto, nil
	case SandboxRequireBwrap, SandboxRequireNone:
		return v, nil
	default:
		return "", fmt.Errorf("sandbox.require %q is invalid (expected %q, %q, or %q)",
			s.Require, SandboxRequireAuto, SandboxRequireBwrap, SandboxRequireNone)
	}
}

// IdleTimeoutDuration parses SandboxConfig.IdleTimeout (default 15m when unset;
// "0" / "off" / "false" / "disabled" returns 0). Invalid or negative durations fail closed.
func (s SandboxConfig) IdleTimeoutDuration() (time.Duration, error) {
	v := strings.TrimSpace(strings.ToLower(s.IdleTimeout))
	if v == "" {
		return DefaultSandboxIdleTimeout, nil
	}
	switch v {
	case "0", "0s", "0m", "0h", "off", "false", "disabled":
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("sandbox.idle_timeout %q: %w", s.IdleTimeout, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("sandbox.idle_timeout %q must not be negative", s.IdleTimeout)
	}
	return d, nil
}

// OrphanScanIntervalDuration parses SandboxConfig.OrphanScanInterval (default 10m when unset;
// "0" / "off" / "false" / "disabled" returns 0 to disable periodic scanning).
func (s SandboxConfig) OrphanScanIntervalDuration() (time.Duration, error) {
	v := strings.TrimSpace(strings.ToLower(s.OrphanScanInterval))
	if v == "" {
		return DefaultSandboxOrphanScanInterval, nil
	}
	switch v {
	case "0", "0s", "0m", "0h", "off", "false", "disabled":
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("sandbox.orphan_scan_interval %q: %w", s.OrphanScanInterval, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("sandbox.orphan_scan_interval %q must not be negative", s.OrphanScanInterval)
	}
	return d, nil
}

// OrphanGracePeriodDuration parses SandboxConfig.OrphanGracePeriod (default 15m when unset).
// Must be a positive duration so in-flight creates always have a non-zero safety margin.
func (s SandboxConfig) OrphanGracePeriodDuration() (time.Duration, error) {
	v := strings.TrimSpace(strings.ToLower(s.OrphanGracePeriod))
	if v == "" {
		return DefaultSandboxOrphanGracePeriod, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("sandbox.orphan_grace_period %q: %w", s.OrphanGracePeriod, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("sandbox.orphan_grace_period %q must be positive", s.OrphanGracePeriod)
	}
	return d, nil
}

// Wake-queue admission defaults and bounds for [orchestrator].
const (
	DefaultWakeMaxActive       = 8
	MaxWakeMaxActive           = 256
	DefaultWakeColdBootsPerSec = 4.0
	MaxWakeColdBootsPerSec     = 1000.0
	DefaultWakeColdBootBurst   = 6
	MaxWakeColdBootBurst       = 1024
)

// OrchestratorConfig configures the orchestrator wake queue ([orchestrator]).
// A zero value for any field selects its default; negative or out-of-range
// values are rejected by Validate (fail closed).
type OrchestratorConfig struct {
	// MaxActive caps concurrently active (awake or booting) agents. Default 8, range 1..256.
	MaxActive int `toml:"max_active"`
	// ColdBootsPerSec is the sustained cold-boot admission rate. Default 4, range (0, 1000].
	ColdBootsPerSec float64 `toml:"cold_boots_per_sec"`
	// ColdBootBurst is the cold-boot token bucket size. When unset it is
	// max(6, max_active) so a raised max_active is not throttled by the bucket.
	ColdBootBurst int `toml:"cold_boot_burst"`
}

// Validate rejects negative and out-of-range wake-queue settings.
func (o OrchestratorConfig) Validate() error {
	if o.MaxActive < 0 || o.MaxActive > MaxWakeMaxActive {
		return fmt.Errorf("orchestrator.max_active %d out of range (0 for default %d, or 1..%d)", o.MaxActive, DefaultWakeMaxActive, MaxWakeMaxActive)
	}
	if math.IsNaN(o.ColdBootsPerSec) || o.ColdBootsPerSec < 0 || o.ColdBootsPerSec > MaxWakeColdBootsPerSec {
		return fmt.Errorf("orchestrator.cold_boots_per_sec %v out of range (0 for default %v, or up to %v)", o.ColdBootsPerSec, DefaultWakeColdBootsPerSec, MaxWakeColdBootsPerSec)
	}
	if o.ColdBootBurst < 0 || o.ColdBootBurst > MaxWakeColdBootBurst {
		return fmt.Errorf("orchestrator.cold_boot_burst %d out of range (0 for default, or 1..%d)", o.ColdBootBurst, MaxWakeColdBootBurst)
	}
	return nil
}

// EffectiveMaxActive returns MaxActive with the default applied.
func (o OrchestratorConfig) EffectiveMaxActive() int {
	if o.MaxActive <= 0 {
		return DefaultWakeMaxActive
	}
	return o.MaxActive
}

// EffectiveColdBootsPerSec returns ColdBootsPerSec with the default applied.
func (o OrchestratorConfig) EffectiveColdBootsPerSec() float64 {
	if o.ColdBootsPerSec <= 0 {
		return DefaultWakeColdBootsPerSec
	}
	return o.ColdBootsPerSec
}

// EffectiveColdBootBurst returns ColdBootBurst, defaulting to
// max(DefaultWakeColdBootBurst, effective max_active).
func (o OrchestratorConfig) EffectiveColdBootBurst() int {
	if o.ColdBootBurst > 0 {
		return o.ColdBootBurst
	}
	return max(DefaultWakeColdBootBurst, o.EffectiveMaxActive())
}

// ValidateSandboxConfig validates the [sandbox] configuration block statically
// without spawning drivers or making network calls.
func (c Config) ValidateSandboxConfig() error {
	return c.Sandbox.Validate()
}

// Validate checks sandbox defaults and every [[sandbox.drivers]] entry statically.
func (s SandboxConfig) Validate() error {
	if _, err := s.SandboxRequireMode(); err != nil {
		return err
	}
	if _, err := s.IdleTimeoutDuration(); err != nil {
		return err
	}
	if _, err := s.OrphanScanIntervalDuration(); err != nil {
		return err
	}
	if _, err := s.OrphanGracePeriodDuration(); err != nil {
		return err
	}
	if strings.ContainsRune(s.DefaultSpec, 0) {
		return fmt.Errorf("sandbox.default_spec must not contain NUL bytes")
	}
	if err := s.Sleep.Validate(); err != nil {
		return err
	}
	globalSleep := make(map[string]bool, len(s.Sleep.Tiers))
	for _, t := range s.Sleep.Tiers {
		globalSleep[t] = true
	}

	seen := make(map[string]bool, len(s.Drivers))
	for i, drv := range s.Drivers {
		name := strings.TrimSpace(drv.Name)
		if name == "" {
			return fmt.Errorf("sandbox.drivers[%d]: name is required", i)
		}
		if strings.ContainsAny(name, " \t\r\n\x00") {
			return fmt.Errorf("sandbox.drivers[%d] (%q): name must not contain whitespace or NUL bytes", i, drv.Name)
		}
		if seen[name] {
			return fmt.Errorf("sandbox.drivers[%d]: duplicate driver name %q", i, name)
		}
		seen[name] = true

		bin := strings.TrimSpace(drv.Bin)
		if bin == "" {
			return fmt.Errorf("sandbox.drivers[%q]: bin is required", name)
		}
		if strings.ContainsRune(bin, 0) {
			return fmt.Errorf("sandbox.drivers[%q]: bin must not contain NUL bytes", name)
		}

		minIso := drv.EffectiveMinIsolation()
		if minIso != "I3" && minIso != "I4" {
			return fmt.Errorf("sandbox.drivers[%q]: min_isolation %q is invalid (remote drivers require I3 or I4)", name, drv.MinIsolation)
		}

		reqAtt := strings.TrimSpace(drv.RequireAttestationSource)
		switch reqAtt {
		case "", sandboxdriver.AttestationSourceDriverProbe, sandboxdriver.AttestationSourceControlPlane:
		default:
			return fmt.Errorf("sandbox.drivers[%q]: invalid require_attestation_source %q (expected \"\", %q, or %q)",
				name, drv.RequireAttestationSource, sandboxdriver.AttestationSourceDriverProbe, sandboxdriver.AttestationSourceControlPlane)
		}

		if ep := strings.TrimSpace(drv.EgressProfile); ep != "" {
			if err := sandboxdriver.ValidateEgressProfile(ep); err != nil {
				return fmt.Errorf("sandbox.drivers[%q]: egress_profile: %w", name, err)
			}
		}
		if cv := strings.TrimSpace(drv.DefaultClaudeVersion); cv != "" {
			if !isPinnedSemver(cv) {
				return fmt.Errorf("sandbox.drivers[%q]: default_claude_version %q must be an exact pinned semver (e.g. 2.1.72)", name, cv)
			}
		}
		if ov := strings.TrimSpace(drv.DefaultOpencodeVersion); ov != "" {
			if !isPinnedSemver(ov) {
				return fmt.Errorf("sandbox.drivers[%q]: default_opencode_version %q must be an exact pinned semver (e.g. 2.2.6)", name, ov)
			}
		}
		if av := strings.TrimSpace(drv.DefaultAgyVersion); av != "" {
			if !isPinnedSemver(av) {
				return fmt.Errorf("sandbox.drivers[%q]: default_agy_version %q must be an exact pinned semver (e.g. 1.5.31)", name, av)
			}
		}
		agyURL := strings.TrimSpace(drv.AgyInstallURL)
		agySHA := strings.TrimSpace(drv.AgyInstallSHA512)
		if (agyURL != "") != (agySHA != "") {
			return fmt.Errorf("sandbox.drivers[%q]: agy_install_url and agy_install_sha512 must be configured together", name)
		}
		if agyURL != "" {
			if !isValidHTTPURLNoUserinfo(agyURL) {
				return fmt.Errorf("sandbox.drivers[%q]: agy_install_url %q must be a valid http(s) URL without userinfo", name, agyURL)
			}
		}
		if agySHA != "" {
			if !isValidSHA512Hex(agySHA) {
				return fmt.Errorf("sandbox.drivers[%q]: agy_install_sha512 must be a 128-character hex SHA-512 digest", name)
			}
		}
		if gwURL := strings.TrimSpace(drv.AgyGatewayURL); gwURL != "" {
			if !isValidHTTPURLNoUserinfo(gwURL) {
				return fmt.Errorf("sandbox.drivers[%q]: agy_gateway_url %q must be a valid http(s) URL without userinfo", name, gwURL)
			}
		}
		if wp := strings.ToLower(strings.TrimSpace(drv.AgyGatewayWireProtocol)); wp != "" {
			if wp != "openai" && wp != "genai" {
				return fmt.Errorf("sandbox.drivers[%q]: agy_gateway_wire_protocol %q must be \"openai\" or \"genai\"", name, drv.AgyGatewayWireProtocol)
			}
		}

		if ks := strings.TrimSpace(drv.KeepaliveInterval); ks != "" {
			d, err := time.ParseDuration(ks)
			if err != nil {
				return fmt.Errorf("sandbox.drivers[%q]: keepalive_interval %q: %w", name, drv.KeepaliveInterval, err)
			}
			if err := sandboxdriver.ValidateKeepaliveInterval(d); err != nil {
				return fmt.Errorf("sandbox.drivers[%q]: keepalive_interval %q: %w", name, drv.KeepaliveInterval, err)
			}
		}
		if kt := strings.TrimSpace(drv.KeepaliveTimeout); kt != "" {
			d, err := time.ParseDuration(kt)
			if err != nil || d <= 0 {
				return fmt.Errorf("sandbox.drivers[%q]: keepalive_timeout %q must be a positive duration", name, drv.KeepaliveTimeout)
			}
		}
		if len(drv.SleepTiers) > 0 {
			field := fmt.Sprintf("sandbox.drivers[%q].sleep_tiers", name)
			if err := validateSleepTierList(field, drv.SleepTiers); err != nil {
				return err
			}
			for _, t := range drv.SleepTiers {
				if !globalSleep[t] {
					return fmt.Errorf("%s: tier %q is not in sandbox.sleep.tiers %v (a driver list may only narrow the global list)", field, t, s.Sleep.Tiers)
				}
			}
		}
		if drv.MaxMissedKeepalives < 0 {
			return fmt.Errorf("sandbox.drivers[%q]: max_missed_keepalives (%d) must not be negative", name, drv.MaxMissedKeepalives)
		}
		if pi := strings.TrimSpace(drv.PollInterval); pi != "" {
			d, err := time.ParseDuration(pi)
			if err != nil || d <= 0 {
				return fmt.Errorf("sandbox.drivers[%q]: poll_interval %q must be a positive duration", name, drv.PollInterval)
			}
		}
		if st := strings.TrimSpace(drv.StatusTimeout); st != "" {
			d, err := time.ParseDuration(st)
			if err != nil || d <= 0 {
				return fmt.Errorf("sandbox.drivers[%q]: status_timeout %q must be a positive duration", name, drv.StatusTimeout)
			}
		}

		for k, v := range drv.Env {
			if !isValidEnvVarName(k) {
				return fmt.Errorf("sandbox.drivers[%q]: invalid env key %q", name, k)
			}
			if strings.ContainsRune(v, 0) {
				return fmt.Errorf("sandbox.drivers[%q]: env[%q] contains NUL byte", name, k)
			}
		}
		for _, k := range drv.EnvFrom {
			if !isValidEnvVarName(k) {
				return fmt.Errorf("sandbox.drivers[%q]: invalid env_from name %q", name, k)
			}
		}
	}

	if def := strings.TrimSpace(s.DefaultDriver); def != "" && !seen[def] {
		return fmt.Errorf("sandbox.default_driver %q does not match any configured [[sandbox.drivers]] entry", def)
	}
	return nil
}

func isValidEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
		} else if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isPinnedSemver(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" {
		return false
	}
	main, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(main, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	if hasPre {
		if pre == "" {
			return false
		}
		for i := 0; i < len(pre); i++ {
			c := pre[i]
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '.' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ValidateDriverBinary performs a static startup check (zero network calls,
// zero process execution) verifying that bin exists (directly or on PATH),
// is a regular file (not a directory), and has at least one executable bit set.
func ValidateDriverBinary(bin string) error {
	bin = strings.TrimSpace(bin)
	if bin == "" {
		return fmt.Errorf("driver binary path is empty")
	}
	if strings.ContainsRune(bin, 0) {
		return fmt.Errorf("driver binary path %q contains NUL byte", bin)
	}
	resolved := bin
	if !strings.ContainsRune(bin, os.PathSeparator) && !strings.ContainsRune(bin, '/') {
		p, err := exec.LookPath(bin)
		if err != nil {
			return fmt.Errorf("driver binary %q not found on PATH: %w", bin, err)
		}
		resolved = p
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("driver binary %q: %w", bin, err)
	}
	if info.IsDir() {
		return fmt.Errorf("driver binary %q is a directory", bin)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("driver binary %q is not a regular file", bin)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("driver binary %q is not executable", bin)
	}
	return nil
}

// LookupEnvWithFile returns an environment lookup function that checks the
// current process environment first and falls back to KEY=VALUE entries in envFilePath.
func LookupEnvWithFile(envFilePath string) func(string) (string, bool) {
	fileEnv := ReadEnvFile(envFilePath)
	return func(key string) (string, bool) {
		if v, ok := os.LookupEnv(key); ok {
			return v, true
		}
		if v, ok := fileEnv[key]; ok {
			return v, true
		}
		return "", false
	}
}

// ReadAuthTokenFile reads a control-plane auth token from path, failing closed
// unless path is a regular file with no group or world permission bits (0600 or
// stricter) and contains a non-empty token after trimming whitespace.
func ReadAuthTokenFile(path string) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return "", fmt.Errorf("YOKE_AUTH_TOKEN_FILE path is empty")
	}
	fi, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("stat YOKE_AUTH_TOKEN_FILE %q: %w", p, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("YOKE_AUTH_TOKEN_FILE %q must be a regular file", p)
	}
	perm := fi.Mode().Perm()
	if perm&0o077 != 0 {
		return "", fmt.Errorf("YOKE_AUTH_TOKEN_FILE %q has insecure permissions %04o (require 0600, no group/other access)", p, perm)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("read YOKE_AUTH_TOKEN_FILE %q: %w", p, err)
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", fmt.Errorf("YOKE_AUTH_TOKEN_FILE %q is empty", p)
	}
	return tok, nil
}

// ResolveDriverEnv constructs an explicit DriverEnv slice (KEY=VALUE) for an
// out-of-process driver subprocess from allowlisted drv.EnvFrom keys and explicit
// drv.Env entries without leaking arbitrary host environment variables.
// Explicit drv.Env entries take precedence over drv.EnvFrom for the same key.
// Control-plane authority variables (YOKE_AUTH_TOKEN, YOKE_SOCKET, etc.) are
// always stripped. When lookup is nil, ResolveDriverEnv checks process env with
// fallback to ~/.config/yoke/env.
func ResolveDriverEnv(drv SandboxDriverConfig, lookup func(string) (string, bool)) []string {
	if lookup == nil {
		lookup = LookupEnvWithFile(DefaultEnvPath())
	}
	merged := make(map[string]string, len(drv.Env)+len(drv.EnvFrom))
	for _, key := range drv.EnvFrom {
		if !isValidEnvVarName(key) || sandboxdriver.IsControlPlaneAuthorityEnvKey(key) {
			continue
		}
		if v, ok := lookup(key); ok && !strings.ContainsRune(v, 0) {
			merged[key] = v
		}
	}
	for k, v := range drv.Env {
		if !isValidEnvVarName(k) || sandboxdriver.IsControlPlaneAuthorityEnvKey(k) || strings.ContainsRune(v, 0) {
			continue
		}
		merged[k] = v
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func isValidSHA512Hex(s string) bool {
	if len(s) != 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isValidHTTPURLNoUserinfo(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n\x00") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if strings.TrimSpace(u.Host) == "" || u.User != nil {
		return false
	}
	return true
}
