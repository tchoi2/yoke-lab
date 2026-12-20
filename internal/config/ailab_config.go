package config

import (
	"os"
	"strings"
)

// AILabConfig holds yoke-lab multi-user isolation, vault MCP, and local-only policy settings.
// Configured under `[ailab]` in each per-user `/var/lib/yoke-lab/<user>/config.toml`.
type AILabConfig struct {
	Enabled           bool     `toml:"enabled"`
	Owner             string   `toml:"owner"`               // "tomas" | "lingnan" | "michael"
	TrustedGatewayUID int      `toml:"trusted_gateway_uid"` // Linux UID of `yoke-gateway` (-1 = unset)
	LocalOnly         bool     `toml:"local_only"`          // hard-lock entire daemon to local/* models (e.g. Michael)
	DisabledTools     []string `toml:"disabled_tools"`      // e.g. ["bash","write","edit","read","view_image"]
	LabToolsURL       string   `toml:"lab_tools_url"`       // default http://127.0.0.1:8002
	VaultKeyFile      string   `toml:"vault_key_file"`      // 0600 file containing X-Lab-User-Key
	AgyRunnerSocket   string   `toml:"agy_runner_socket"`   // e.g. /run/yoke-agy/tomas.sock
	AttachmentsDir    string   `toml:"attachments_dir"`     // 0700 per-user upload dir
	AllowedVaults     []string `toml:"allowed_vaults"`      // UI/policy list of vault IDs
	Reserve5h         float64  `toml:"reserve_5h"`          // display hint (default 0.15)
	ReserveWeekly     float64  `toml:"reserve_weekly"`      // display hint (default 0.075)
}

// LoadVaultKey returns the per-user X-Lab-User-Key from VaultKeyFile (or empty string if none).
func (c AILabConfig) LoadVaultKey() string {
	p := strings.TrimSpace(c.VaultKeyFile)
	if p == "" {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// EffectiveLabToolsURL returns LabToolsURL or the default loopback lab-tools bridge.
func (c AILabConfig) EffectiveLabToolsURL() string {
	u := strings.TrimRight(strings.TrimSpace(c.LabToolsURL), "/")
	if u == "" {
		return "http://127.0.0.1:8002"
	}
	return u
}
