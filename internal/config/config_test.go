package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndNormalize(t *testing.T) {
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "config.toml")
	err := os.WriteFile(cfgFile, []byte(`
data_dir = "`+tmp+`/data"
listen_addr = "192.168.1.157:7070"
model = "gemini-2.5-flash"
model_limit = 4
api_model_share = 10
compact_tokens = 120000
trusted_cidrs = ["192.168.1.0/24", "192.168.9.0/24"]
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Model != "gemini-2.5-flash" {
		t.Fatalf("got model %q", cfg.Model)
	}
	// APIModelShare must clamp to ModelLimit - 1 so interactive sessions always keep >=1 slot
	if cfg.APIModelShare != 3 {
		t.Fatalf("expected APIModelShare=3, got %d", cfg.APIModelShare)
	}
	if cfg.CompactTokens != 120000 {
		t.Fatalf("expected CompactTokens=120000, got %d", cfg.CompactTokens)
	}
}

func TestRemoteServersAndTawlServerEnv(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`
[[remote_servers]]
name = "devbox"
url = "https://devbox.example.ts.net:7070"
token_env = "DEVBOX_TAWL_TOKEN"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TAWL_SERVER", "https://other:7070")
	t.Setenv("DEVBOX_TAWL_TOKEN", "abc")
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "https://other:7070" {
		t.Fatalf("Server=%q", cfg.Server)
	}
	if len(cfg.RemoteServers) != 1 || cfg.RemoteServers[0].Token() != "abc" {
		t.Fatalf("RemoteServers=%+v", cfg.RemoteServers)
	}
}

func TestGeminiAuthConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`
gemini_auth = "bearer"

[[providers]]
name = "gateway"
kind = "gemini"
base_url = "https://example.invalid/gemini/v1beta"
auth = "bearer"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GeminiAuth != "bearer" {
		t.Fatalf("GeminiAuth=%q want bearer", cfg.GeminiAuth)
	}
	if len(cfg.Providers) != 1 || cfg.Providers[0].Auth != "bearer" {
		t.Fatalf("Providers=%+v", cfg.Providers)
	}
}
