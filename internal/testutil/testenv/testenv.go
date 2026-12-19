// Package testenv provides test-scoped environment isolation helpers.
package testenv

import (
	"os"
	"testing"
)

// AgyGatewayVars are the host environment variables that the agy adapter reads
// or forwards when launching agy (jailed or non-jailed).
var AgyGatewayVars = []string{
	"AGY_LLM_GATEWAY_URL",
	"AGY_LLM_GATEWAY_API_KEY",
	"AGY_LLM_GATEWAY_WIRE_PROTOCOL",
	"AGY_LLM_GATEWAY_MODELS",
	"AGY_LLM_GATEWAY_CA_CERT",
	"SSL_CERT_FILE",
	"YOKE_GATEWAY_CA_PATH",
}

// ClaudeGatewayVars are the host environment variables that the claudecode
// adapter reads or forwards when launching claude.
var ClaudeGatewayVars = []string{
	"ANTHROPIC_BASE_URL",
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_AUTH_TOKEN",
	"CLAUDE_CODE_OAUTH_TOKEN",
}

// OpenCodeHostVars are the host environment variables that the opencode adapter
// reads or forwards for server auth and documented jailed provider passthrough.
var OpenCodeHostVars = []string{
	"OPENCODE_SERVER_PASSWORD",
	"OPENCODE_SERVER_USERNAME",
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"OPENAI_BASE_URL",
	"GEMINI_API_KEY",
	"GOOGLE_API_KEY",
	"GOOGLE_GENERATIVE_AI_API_KEY",
	"OPENROUTER_API_KEY",
	"GROQ_API_KEY",
	"MISTRAL_API_KEY",
	"XAI_API_KEY",
	"DEEPSEEK_API_KEY",
	"TOGETHER_API_KEY",
	"FIREWORKS_API_KEY",
}

// ProviderAPIKeyVars are ambient model-provider credentials and endpoint
// overrides that config.Default / config.Load and provider.RouterProvider read.
var ProviderAPIKeyVars = []string{
	"GEMINI_API_KEY",
	"GOOGLE_API_KEY",
	"OPENAI_API_KEY",
	"OPENAI_BASE_URL",
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_BASE_URL",
	"LOCAL_API_KEY",
}

// YokeConfigVars are ambient YOKE_* overrides read by config.Default /
// config.Load.
var YokeConfigVars = []string{
	"YOKE_CONFIG",
	"YOKE_HOME",
	"YOKE_SOCKET",
	"YOKE_INGEST_SOCKET",
	"YOKE_SPECS_DIR",
	"YOKE_VIEW_PROFILES_DIR",
	"YOKE_MODEL",
	"YOKE_AUTH_TOKEN",
	"YOKE_AUTH_TOKEN_FILE",
	"YOKE_SERVER",
	"YOKE_DAILY_BUDGET_USD",
	"YOKE_ALLOW_UNTRACKED_COST",
}

// Unset removes each variable in keys from the process environment for the
// duration of t and restores its original presence and value during t.Cleanup.
// Calling t.Setenv first preserves Go's t.Parallel() guard and standard
// restoration semantics, while os.Unsetenv ensures os.LookupEnv reports unset
// and os.Environ() carries no empty "KEY=" entry.
func Unset(t testing.TB, keys ...string) {
	t.Helper()
	for _, k := range keys {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("unsetenv %s: %v", k, err)
		}
	}
}

// ClearAgyGateway unsets ambient agy gateway and TLS CA environment variables
// for the duration of t.
func ClearAgyGateway(t testing.TB) {
	t.Helper()
	Unset(t, AgyGatewayVars...)
}

// ClearClaudeGateway unsets ambient Anthropic / Claude Code gateway and
// credential environment variables for the duration of t.
func ClearClaudeGateway(t testing.TB) {
	t.Helper()
	Unset(t, ClaudeGatewayVars...)
}

// ClearOpenCodeHost unsets ambient OpenCode server auth and provider API key
// environment variables for the duration of t.
func ClearOpenCodeHost(t testing.TB) {
	t.Helper()
	Unset(t, OpenCodeHostVars...)
}

// ClearProviderAndYokeConfig unsets ambient provider API keys and YOKE_* config
// overrides for the duration of t.
func ClearProviderAndYokeConfig(t testing.TB) {
	t.Helper()
	Unset(t, ProviderAPIKeyVars...)
	Unset(t, YokeConfigVars...)
}
