package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/testutil/testenv"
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
	testenv.ClearProviderAndYokeConfig(t)
	testenv.Unset(t, "MY_GW_KEY")
	dir := t.TempDir()
	t.Setenv("YOKE_CONFIG", filepath.Join(dir, "config.toml"))
	t.Setenv("HOME", dir)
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

func TestProviderCredentialForUpstreamKindAndBaseURL(t *testing.T) {
	const up = "https://gw.example.com/openai/v1"
	cases := []struct {
		name        string
		cfg         Config
		upstream    string
		kind        string
		wantKey     string
		wantMatched bool
	}{
		{"exact openai match", Config{Providers: []ProviderConfig{gwProv("openai", up, "prov")}}, up, "openai", "prov", true},
		{"kind case and space", Config{Providers: []ProviderConfig{gwProv(" OpenAI ", up, "prov")}}, up, "openai", "prov", true},
		{"trailing slash host case default port", Config{Providers: []ProviderConfig{gwProv("openai", "HTTPS://GW.example.com:443/openai/v1/", "prov")}}, up, "openai", "prov", true},
		{"gemini kind for genai", Config{Providers: []ProviderConfig{gwProv("gemini", up, "g")}}, up, "gemini", "g", true},
		{"wrong kind never matches", Config{Providers: []ProviderConfig{gwProv("anthropic", up, "a"), gwProv("gemini", up, "g")}}, up, "openai", "", false},
		{"empty kind never matches", Config{Providers: []ProviderConfig{gwProv("", up, "x")}}, up, "openai", "", false},
		{"empty wanted kind", Config{Providers: []ProviderConfig{gwProv("openai", up, "x")}}, up, "", "", false},
		{"different host", Config{Providers: []ProviderConfig{gwProv("openai", "https://other.example.com/openai/v1", "x")}}, up, "openai", "", false},
		{"different scheme", Config{Providers: []ProviderConfig{gwProv("openai", "http://gw.example.com/openai/v1", "x")}}, up, "openai", "", false},
		{"different port", Config{Providers: []ProviderConfig{gwProv("openai", "https://gw.example.com:8443/openai/v1", "x")}}, up, "openai", "", false},
		{"path prefix is not a match", Config{Providers: []ProviderConfig{gwProv("openai", "https://gw.example.com/openai", "x")}}, up, "openai", "", false},
		{"longer path is not a match", Config{Providers: []ProviderConfig{gwProv("openai", up+"/x", "x")}}, up, "openai", "", false},
		{"userinfo never matches", Config{Providers: []ProviderConfig{gwProv("openai", "https://u@gw.example.com/openai/v1", "x")}}, up, "openai", "", false},
		{"top-level openai key never used", Config{OpenAIAPIKey: "top", GeminiAPIKey: "top"}, up, "openai", "", false},
		{"matched entry without key fails closed, no fallthrough to later key-bearing entry of other kind", Config{Providers: []ProviderConfig{{Name: "a", Kind: "openai", BaseURL: up, APIKeyEnv: "UNSET"}, gwProv("gemini", up, "g")}}, up, "openai", "", true},
		{"second matching entry with key wins over keyless first", Config{Providers: []ProviderConfig{{Name: "a", Kind: "openai", BaseURL: up}, gwProv("openai", up, "second")}}, up, "openai", "second", true},
		{"invalid upstream", Config{Providers: []ProviderConfig{gwProv("openai", up, "x")}}, "not a url", "openai", "", false},
	}
	for _, tc := range cases {
		key, _, matched := tc.cfg.ProviderCredentialForUpstream(tc.upstream, tc.kind)
		if key != tc.wantKey || matched != tc.wantMatched {
			t.Errorf("%s: got (%q,%v) want (%q,%v)", tc.name, key, matched, tc.wantKey, tc.wantMatched)
		}
	}
}
