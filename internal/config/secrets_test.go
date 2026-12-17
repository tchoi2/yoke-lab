package config

import (
	"reflect"
	"testing"
)

func TestProviderAPIKeyEnvNames(t *testing.T) {
	c := Config{Providers: []ProviderConfig{
		{Name: "a", APIKeyEnv: "GATEWAY_API_KEY"},
		{Name: "b", APIKeyEnv: " OTHER_KEY "},
		{Name: "c"},
		{Name: "d", APIKeyEnv: "GATEWAY_API_KEY"},
		{Name: "e", APIKey: "inline-only"},
	}}
	want := []string{"GATEWAY_API_KEY", "OTHER_KEY"}
	if got := c.ProviderAPIKeyEnvNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := (Config{}).ProviderAPIKeyEnvNames(); len(got) != 0 {
		t.Fatalf("empty config: %v", got)
	}
}

func TestDaemonSecretValues(t *testing.T) {
	c := Config{
		GeminiAPIKey: "gem-key-0123456789", OpenAIAPIKey: "oai-key-0123456789",
		AnthropicAPIKey: "ant-key-0123456789", LocalAPIKey: DefaultLocalAPIKey,
		AuthToken: " auth-token-0123456789 ",
		Providers: []ProviderConfig{
			{Name: "a", APIKey: "prov-key-0123456789"},
			{Name: "b", APIKey: "oai-key-0123456789"}, // duplicate of top-level
			{Name: "c", APIKey: ""},
		},
	}
	got := c.DaemonSecretValues()
	want := []string{"gem-key-0123456789", "oai-key-0123456789", "ant-key-0123456789", "auth-token-0123456789", "prov-key-0123456789"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, v := range got {
		if v == DefaultLocalAPIKey || v == "" {
			t.Fatalf("dummy/empty value included: %q", v)
		}
	}
	c.LocalAPIKey = "real-local-key-0123456789"
	found := false
	for _, v := range c.DaemonSecretValues() {
		found = found || v == "real-local-key-0123456789"
	}
	if !found {
		t.Fatal("non-default local key must be included")
	}
	ds := c.DaemonSecrets()
	if len(ds.Values) == 0 {
		t.Fatal("DaemonSecrets must carry values")
	}
}
