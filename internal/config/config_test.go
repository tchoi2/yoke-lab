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

func TestExternalHeartbeatTTLConfig(t *testing.T) {
	def := Default()
	if def.ExternalHeartbeatTTL != "5m" || def.ExternalHeartbeatTTLDuration().Seconds() != 300 {
		t.Fatalf("default ExternalHeartbeatTTL=%q (%v), want 5m", def.ExternalHeartbeatTTL, def.ExternalHeartbeatTTLDuration())
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`external_heartbeat_ttl = "3s"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ExternalHeartbeatTTLDuration().Seconds() != 3 {
		t.Fatalf("parsed TTL=%v, want 3s", cfg.ExternalHeartbeatTTLDuration())
	}

	cfg.ExternalHeartbeatTTL = "0"
	if cfg.ExternalHeartbeatTTLDuration() != 0 {
		t.Fatalf("expected 0 when disabled, got %v", cfg.ExternalHeartbeatTTLDuration())
	}
	cfg.ExternalHeartbeatTTL = "not-a-duration"
	if cfg.ExternalHeartbeatTTLDuration().Seconds() != 300 {
		t.Fatalf("expected fallback 5m on invalid duration, got %v", cfg.ExternalHeartbeatTTLDuration())
	}
}

func TestProviderDiscoverModelsConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`
[[providers]]
name = "default-openai"
kind = "openai"
base_url = "https://gateway.example.invalid/v1"

[[providers]]
name = "implicit-openai"
base_url = "https://implicit.example.invalid/v1"

[[providers]]
name = "optout-openai"
kind = "openai"
base_url = "https://optout.example.invalid/v1"
discover_models = false

[[providers]]
name = "explicit-true"
kind = "openai"
base_url = "https://explicit.example.invalid/v1"
discover_models = true

[[providers]]
name = "custom-gemini"
kind = "gemini"
base_url = "https://gemini.example.invalid/v1beta"
discover_models = true
`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Providers) != 5 {
		t.Fatalf("expected 5 providers, got %d", len(cfg.Providers))
	}

	want := []struct {
		name      string
		nilPtr    bool
		ptrVal    bool
		shouldRun bool
	}{
		{"default-openai", true, false, true},
		{"implicit-openai", true, false, true},
		{"optout-openai", false, false, false},
		{"explicit-true", false, true, true},
		{"custom-gemini", false, true, false},
	}
	for i, w := range want {
		got := cfg.Providers[i]
		if got.Name != w.name {
			t.Fatalf("provider[%d].Name=%q want %q", i, got.Name, w.name)
		}
		if w.nilPtr {
			if got.DiscoverModels != nil {
				t.Fatalf("provider %s: expected nil DiscoverModels, got %v", w.name, *got.DiscoverModels)
			}
		} else {
			if got.DiscoverModels == nil || *got.DiscoverModels != w.ptrVal {
				t.Fatalf("provider %s: expected DiscoverModels=%v, got %v", w.name, w.ptrVal, got.DiscoverModels)
			}
		}
		if got.ShouldDiscoverModels() != w.shouldRun {
			t.Fatalf("provider %s: ShouldDiscoverModels()=%v want %v", w.name, got.ShouldDiscoverModels(), w.shouldRun)
		}
	}
}

func TestViewProfilesDirConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("model = \"gemini-4-neon\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TAWL_VIEW_PROFILES_DIR", "")

	// Default resolves to <configDir>/views when unset in config.toml.
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	wantDefault := filepath.Join(dir, "views")
	if cfg.ViewProfilesDir != wantDefault {
		t.Fatalf("ViewProfilesDir=%q, want %q", cfg.ViewProfilesDir, wantDefault)
	}

	// Explicit config.toml value overrides default.
	customDir := filepath.Join(dir, "custom-views")
	if err := os.WriteFile(p, []byte("view_profiles_dir = "+`"`+customDir+`"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.ViewProfilesDir != customDir {
		t.Fatalf("ViewProfilesDir=%q, want %q", cfg2.ViewProfilesDir, customDir)
	}

	// Env var overrides config.toml.
	envDir := filepath.Join(dir, "env-views")
	t.Setenv("TAWL_VIEW_PROFILES_DIR", envDir)
	cfg3, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg3.ViewProfilesDir != envDir {
		t.Fatalf("ViewProfilesDir=%q, want %q", cfg3.ViewProfilesDir, envDir)
	}
}
