package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gwProv(kind, base, key string) ProviderConfig {
	return ProviderConfig{Name: "gw", Kind: kind, BaseURL: base, APIKey: key}
}

func TestGatewayCredentialForUpstream(t *testing.T) {
	const up = "https://gw.example.com/anthropic"
	cases := []struct {
		name     string
		cfg      Config
		upstream string
		want     string
	}{
		{"inline key overrides anthropic key", Config{AnthropicAPIKey: "default", Providers: []ProviderConfig{gwProv("anthropic", up, "prov")}}, up, "prov"},
		{"trailing slash and host case", Config{Providers: []ProviderConfig{gwProv("Anthropic ", "HTTPS://GW.Example.COM/anthropic/", "prov")}}, up, "prov"},
		{"default port", Config{Providers: []ProviderConfig{gwProv("anthropic", "https://gw.example.com:443/anthropic", "prov")}}, up, "prov"},
		{"different host falls back", Config{AnthropicAPIKey: "default", Providers: []ProviderConfig{gwProv("anthropic", "https://other.example.com/anthropic", "prov")}}, up, "default"},
		{"different path falls back", Config{AnthropicAPIKey: "default", Providers: []ProviderConfig{gwProv("anthropic", "https://gw.example.com/other", "prov")}}, up, "default"},
		{"path prefix is not a match", Config{AnthropicAPIKey: "default", Providers: []ProviderConfig{gwProv("anthropic", "https://gw.example.com", "prov")}}, up, "default"},
		{"kind openai ignored", Config{AnthropicAPIKey: "default", Providers: []ProviderConfig{gwProv("openai", up, "prov")}}, up, "default"},
		{"empty kind ignored", Config{Providers: []ProviderConfig{gwProv("", up, "prov")}}, up, ""},
		{"matching entry without key never leaks anthropic key", Config{AnthropicAPIKey: "default", Providers: []ProviderConfig{{Name: "gw", Kind: "anthropic", BaseURL: up, APIKeyEnv: "UNSET_GW_KEY"}}}, up, ""},
		{"no provider no key", Config{}, up, ""},
		{"no match uses anthropic key", Config{AnthropicAPIKey: "default"}, "https://api.anthropic.com", "default"},
	}
	for _, tc := range cases {
		if got, _ := tc.cfg.GatewayCredentialForUpstream(tc.upstream); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestGatewayCredentialForUpstreamEnvPerLaunch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("YOKE_CONFIG", filepath.Join(dir, "config.toml"))
	t.Setenv("HOME", dir)
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("MY_GW_KEY", "")
	toml := "[[providers]]\nname = \"gw\"\nkind = \"anthropic\"\nbase_url = \"https://gw.example.com/\"\napi_key_env = \"MY_GW_KEY\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func() Config {
		c, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		c.AnthropicAPIKey = "default"
		return c
	}
	if k, name := load().GatewayCredentialForUpstream("https://gw.example.com"); k != "" || name != "gw" {
		t.Fatalf("unset env: got %q,%q want empty,gw", k, name)
	}
	t.Setenv("MY_GW_KEY", "env-key")
	if k, _ := load().GatewayCredentialForUpstream("https://gw.example.com"); k != "env-key" {
		t.Fatalf("set env: got %q", k)
	}
	if strings.Contains(toml, "env-key") {
		t.Fatal("unreachable")
	}
}
