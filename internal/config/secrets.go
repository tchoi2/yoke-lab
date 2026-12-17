package config

import (
	"strings"

	"github.com/tchoi2/yoke/internal/agentproc"
)

// ProviderAPIKeyEnvNames returns every configured [[providers]].api_key_env variable
// name (trimmed, deduplicated, in config order). These variables hold provider
// secrets, so no harness launch may inherit them from the daemon environment.
func (c Config) ProviderAPIKeyEnvNames() []string {
	var out []string
	seen := make(map[string]bool, len(c.Providers))
	for _, p := range c.Providers {
		n := strings.TrimSpace(p.APIKeyEnv)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// DaemonSecretValues returns every resolved secret the daemon holds: each
// [[providers]] key (api_key, or the value resolved from api_key_env), the top-level
// Gemini, OpenAI, Anthropic and local keys, and the daemon auth token. Empty values
// and the dummy DefaultLocalAPIKey are omitted. Values shorter than
// agentproc.MinSecretLen are ignored later by agentproc.VerifyZeroSecretEnv.
func (c Config) DaemonSecretValues() []string {
	candidates := []string{c.GeminiAPIKey, c.OpenAIAPIKey, c.AnthropicAPIKey, c.LocalAPIKey, c.AuthToken}
	for _, p := range c.Providers {
		candidates = append(candidates, p.APIKey)
	}
	var out []string
	seen := make(map[string]bool, len(candidates))
	for _, v := range candidates {
		v = strings.TrimSpace(v)
		if v == "" || v == DefaultLocalAPIKey || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// DaemonSecrets packages ProviderAPIKeyEnvNames and DaemonSecretValues for
// agentproc.SetDaemonSecretSource.
func (c Config) DaemonSecrets() agentproc.DaemonSecrets {
	return agentproc.DaemonSecrets{EnvNames: c.ProviderAPIKeyEnvNames(), Values: c.DaemonSecretValues()}
}
