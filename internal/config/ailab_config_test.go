package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAILabConfigDecode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	raw := `data_dir = "/var/lib/yoke-lab/tomas/data"
socket_path = "/run/yoke-lab/tomas/api.sock"
ingest_socket_path = "/run/yoke-lab/tomas/ingest.sock"
listen_addr = "none"
model = "local/qwen3-moe"

[[providers]]
name = "local"
kind = "openai"
base_url = "http://127.0.0.1:8000/v1"
api_key = "test"

[ailab]
enabled = true
owner = "tomas"
trusted_gateway_uid = 997
local_only = false
disabled_tools = ["bash", "write", "edit", "read", "view_image"]
lab_tools_url = "http://127.0.0.1:8002"
vault_key_file = "/var/lib/yoke-lab/tomas/vault_key"
agy_runner_socket = "/run/yoke-agy/tomas.sock"
attachments_dir = "/var/lib/yoke-lab/tomas/attachments"
allowed_vaults = ["tax_vault", "tomas_finance", "household_finance", "research_datasets"]
reserve_5h = 0.15
reserve_weekly = 0.075
`
	_ = os.WriteFile(p, []byte(raw), 0o600)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load err: %v", err)
	}
	t.Logf("loaded AILab=%+v", cfg.AILab)
	if !cfg.AILab.Enabled || cfg.AILab.TrustedGatewayUID != 997 {
		t.Fatalf("unexpected AILab: %+v", cfg.AILab)
	}
}
