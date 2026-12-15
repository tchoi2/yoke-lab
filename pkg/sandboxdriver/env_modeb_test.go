package sandboxdriver

import (
	"errors"
	"testing"
)

func TestSanitizeSandboxEnvAllowsModeBPlaceholderAndBaseURLOnly(t *testing.T) {
	clean, stripped := SanitizeSandboxEnv(map[string]string{
		"ANTHROPIC_API_KEY":            RemotePlaceholderAPIKey,
		"CLAUDE_CODE_OAUTH_TOKEN":      RemotePlaceholderAPIKey,
		"ANTHROPIC_BASE_URL":           "https://api.anthropic.com",
		"OPENAI_API_KEY":               RemotePlaceholderAPIKey,
		"OPENAI_BASE_URL":              "https://api.openai.com/v1",
		"GEMINI_API_KEY":               RemotePlaceholderAPIKey,
		"GOOGLE_GENERATIVE_AI_API_KEY": RemotePlaceholderAPIKey,
		"OPENROUTER_API_KEY":           RemotePlaceholderAPIKey,
		"GROQ_API_KEY":                 RemotePlaceholderAPIKey,
		"MISTRAL_API_KEY":              RemotePlaceholderAPIKey,
		"XAI_API_KEY":                  RemotePlaceholderAPIKey,
		"DEEPSEEK_API_KEY":             RemotePlaceholderAPIKey,
		"TOGETHER_API_KEY":             RemotePlaceholderAPIKey,
		"FIREWORKS_API_KEY":            RemotePlaceholderAPIKey,
		"AGY_LLM_GATEWAY_API_KEY":      RemotePlaceholderAPIKey,
		"AGY_LLM_GATEWAY_URL":          "https://gateway.example.invalid/v1",
		"NODE_PATH":                    "",
		"YOKE_AUTH_TOKEN":              "secret-token",
	})
	if v, ok := clean["NODE_PATH"]; !ok || v != "" {
		t.Fatalf("NODE_PATH = (%q, %v), want (\"\", true)", v, ok)
	}
	if err := ValidateSandboxEnv(map[string]string{"NODE_PATH": ""}); err != nil {
		t.Fatalf("ValidateSandboxEnv(NODE_PATH=\"\") = %v, want nil", err)
	}
	for _, k := range []string{
		"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "GEMINI_API_KEY",
		"GOOGLE_GENERATIVE_AI_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY",
		"MISTRAL_API_KEY", "XAI_API_KEY", "DEEPSEEK_API_KEY",
		"TOGETHER_API_KEY", "FIREWORKS_API_KEY", "AGY_LLM_GATEWAY_API_KEY",
	} {
		if clean[k] != RemotePlaceholderAPIKey {
			t.Fatalf("%s = %q, want %q", k, clean[k], RemotePlaceholderAPIKey)
		}
	}
	if clean["ANTHROPIC_BASE_URL"] != "https://api.anthropic.com" {
		t.Fatalf("ANTHROPIC_BASE_URL = %q, want https://api.anthropic.com", clean["ANTHROPIC_BASE_URL"])
	}
	if clean["OPENAI_BASE_URL"] != "https://api.openai.com/v1" {
		t.Fatalf("OPENAI_BASE_URL = %q, want https://api.openai.com/v1", clean["OPENAI_BASE_URL"])
	}
	if clean["AGY_LLM_GATEWAY_URL"] != "https://gateway.example.invalid/v1" {
		t.Fatalf("AGY_LLM_GATEWAY_URL = %q, want https://gateway.example.invalid/v1", clean["AGY_LLM_GATEWAY_URL"])
	}
	if len(stripped) != 1 || stripped[0] != "YOKE_AUTH_TOKEN" {
		t.Fatalf("stripped = %v, want [YOKE_AUTH_TOKEN]", stripped)
	}

	// Real keys, arbitrary non-placeholder values, and credentialed base URLs MUST still be rejected!
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"real_anthropic_key", map[string]string{"ANTHROPIC_API_KEY": "sk-ant-real-key-1234567890"}},
		{"real_claude_oauth_token", map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": "sk-" + "ant-" + "oat01-real-oauth-token-1234567890"}},
		{"non_placeholder_claude_oauth_token", map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": "not-the-placeholder"}},
		{"prefix_suffix_claude_oauth_token", map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": RemotePlaceholderAPIKey + "-extra"}},
		{"empty_claude_oauth_token", map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": ""}},
		{"real_openai_key", map[string]string{"OPENAI_API_KEY": "sk-proj-secret1234567890"}},
		{"real_gemini_key", map[string]string{"GEMINI_API_KEY": "AIzaSyRealSecretKey1234567890"}},
		{"real_openrouter_key", map[string]string{"OPENROUTER_API_KEY": "sk-or-v1-realkey1234567890"}},
		{"real_groq_key", map[string]string{"GROQ_API_KEY": "gsk_realkey1234567890"}},
		{"real_agy_gateway_key_sk", map[string]string{"AGY_LLM_GATEWAY_API_KEY": "sk-real-agy-key-1234567890"}},
		{"real_agy_gateway_key_aiza", map[string]string{"AGY_LLM_GATEWAY_API_KEY": "AIzaSyRealSecretKey1234567890"}},
		{"non_placeholder_agy_gateway_key", map[string]string{"AGY_LLM_GATEWAY_API_KEY": "not-the-placeholder"}},
		{"empty_agy_gateway_key", map[string]string{"AGY_LLM_GATEWAY_API_KEY": ""}},
		{"credentialed_agy_gateway_url", map[string]string{"AGY_LLM_GATEWAY_URL": "https://user:pass@gateway.example.invalid"}},
		{"userinfo_agy_gateway_url", map[string]string{"AGY_LLM_GATEWAY_URL": "https://token@gateway.example.invalid"}},
		{"non_http_agy_gateway_url", map[string]string{"AGY_LLM_GATEWAY_URL": "file:///etc/passwd"}},
		{"empty_agy_gateway_url", map[string]string{"AGY_LLM_GATEWAY_URL": ""}},
		{"non_placeholder_anthropic_key", map[string]string{"ANTHROPIC_API_KEY": "not-the-placeholder"}},
		{"non_placeholder_openai_key", map[string]string{"OPENAI_API_KEY": "not-the-placeholder"}},
		{"empty_anthropic_key", map[string]string{"ANTHROPIC_API_KEY": ""}},
		{"empty_openai_key", map[string]string{"OPENAI_API_KEY": ""}},
		{"credentialed_base_url", map[string]string{"ANTHROPIC_BASE_URL": "https://user:pass@api.anthropic.com"}},
		{"credentialed_openai_base_url", map[string]string{"OPENAI_BASE_URL": "https://user:pass@api.openai.com/v1"}},
		{"userinfo_base_url", map[string]string{"ANTHROPIC_BASE_URL": "https://token@api.anthropic.com"}},
		{"non_http_base_url", map[string]string{"ANTHROPIC_BASE_URL": "file:///etc/passwd"}},
		{"anthropic_auth_token", map[string]string{"ANTHROPIC_AUTH_TOKEN": RemotePlaceholderAPIKey}},
		{"github_token_placeholder_rejected", map[string]string{"GITHUB_TOKEN": RemotePlaceholderAPIKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSandboxEnv(tc.env); !errors.Is(err, ErrSecretRejected) {
				t.Fatalf("ValidateSandboxEnv(%v) = %v, want ErrSecretRejected", tc.env, err)
			}
		})
	}
}
