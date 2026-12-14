package sandboxdriver

import (
	"errors"
	"testing"
)

func TestSanitizeSandboxEnvAllowsModeBPlaceholderAndBaseURLOnly(t *testing.T) {
	clean, stripped := SanitizeSandboxEnv(map[string]string{
		"ANTHROPIC_API_KEY":  RemotePlaceholderAPIKey,
		"ANTHROPIC_BASE_URL": "https://api.anthropic.com",
		"OPENAI_API_KEY":     "sk-proj-secret1234567890",
		"YOKE_AUTH_TOKEN":    "secret-token",
	})
	if clean["ANTHROPIC_API_KEY"] != RemotePlaceholderAPIKey {
		t.Fatalf("ANTHROPIC_API_KEY = %q, want %q", clean["ANTHROPIC_API_KEY"], RemotePlaceholderAPIKey)
	}
	if clean["ANTHROPIC_BASE_URL"] != "https://api.anthropic.com" {
		t.Fatalf("ANTHROPIC_BASE_URL = %q, want https://api.anthropic.com", clean["ANTHROPIC_BASE_URL"])
	}
	if len(stripped) != 2 {
		t.Fatalf("stripped = %v, want 2 forbidden keys", stripped)
	}

	// Real key, arbitrary non-placeholder value, and credentialed base URL MUST still be rejected!
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"real_anthropic_key", map[string]string{"ANTHROPIC_API_KEY": "sk-ant-real-key-1234567890"}},
		{"non_placeholder_anthropic_key", map[string]string{"ANTHROPIC_API_KEY": "not-the-placeholder"}},
		{"empty_anthropic_key", map[string]string{"ANTHROPIC_API_KEY": ""}},
		{"credentialed_base_url", map[string]string{"ANTHROPIC_BASE_URL": "https://user:pass@api.anthropic.com"}},
		{"userinfo_base_url", map[string]string{"ANTHROPIC_BASE_URL": "https://token@api.anthropic.com"}},
		{"non_http_base_url", map[string]string{"ANTHROPIC_BASE_URL": "file:///etc/passwd"}},
		{"anthropic_auth_token", map[string]string{"ANTHROPIC_AUTH_TOKEN": RemotePlaceholderAPIKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSandboxEnv(tc.env); !errors.Is(err, ErrSecretRejected) {
				t.Fatalf("ValidateSandboxEnv(%v) = %v, want ErrSecretRejected", tc.env, err)
			}
		})
	}
}
