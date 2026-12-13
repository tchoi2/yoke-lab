package provider

import "strings"

type ModelSpec struct {
	ID               string   `json:"id"`
	Provider         string   `json:"provider"`
	Label            string   `json:"label"`
	ContextWindow    int      `json:"context_window"`
	DefaultMaxOutput int      `json:"default_max_output"`
	Efforts          []string `json:"efforts"`
	DefaultEffort    string   `json:"default_effort"`
	Available        bool     `json:"available"`
	Billing          string   `json:"billing,omitempty"`
	CapacityBilled   bool     `json:"capacity_billed,omitempty"`
	CostUntracked    bool     `json:"cost_untracked,omitempty"`
}

var BuiltinModels = []ModelSpec{
	// Local AI Lab defaults (overridden/enriched dynamically from llama-swap /v1/models when online!)
	{
		ID:               "local/qwen3.8-27b",
		Provider:         "local",
		Label:            "Local · Qwen 3.8 27B",
		ContextWindow:    262_144,
		DefaultMaxOutput: 16_384,
		Efforts:          []string{"minimal", "high"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "local/qwen3-moe",
		Provider:         "local",
		Label:            "Local · Qwen 3 MoE (35B-A3B)",
		ContextWindow:    262_144,
		DefaultMaxOutput: 16_384,
		Efforts:          []string{"minimal", "high"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "local/qwen3-coder",
		Provider:         "local",
		Label:            "Local · Qwen 3 Coder",
		ContextWindow:    262_144,
		DefaultMaxOutput: 16_384,
		Efforts:          []string{"minimal", "high"},
		DefaultEffort:    "high",
		Available:        true,
	},
	// Google Gemini
	{
		ID:               "gemini-4-neon",
		Provider:         "gemini",
		Label:            "Gemini Neon 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "gemini-4-hydrogen",
		Provider:         "gemini",
		Label:            "Gemini Hydrogen 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "gemini-4-carbon",
		Provider:         "gemini",
		Label:            "Gemini Carbon 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "medium",
		Available:        true,
	},
	{
		ID:               "gemini-3.8-flash",
		Provider:         "gemini",
		Label:            "Gemini 3.8 Flash",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "medium",
		Available:        true,
	},
	{
		ID:               "gemini-3.5-flash-lite",
		Provider:         "gemini",
		Label:            "Gemini 3.5 Flash-Lite",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "minimal",
		Available:        true,
	},
	{
		ID:               "gemini-3.1-pro",
		Provider:         "gemini",
		Label:            "Gemini 3.1 Pro",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "gemini-2.5-pro",
		Provider:         "gemini",
		Label:            "Gemini 2.5 Pro",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "gemini-2.5-flash",
		Provider:         "gemini",
		Label:            "Gemini 2.5 Flash",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "medium",
		Available:        true,
	},
	// Anthropic Claude
	{
		ID:               "anthropic/claude-opus-4-6",
		Provider:         "anthropic",
		Label:            "Claude Opus 4.6",
		ContextWindow:    200_000,
		DefaultMaxOutput: 32_000,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "anthropic/claude-sonnet-4-6",
		Provider:         "anthropic",
		Label:            "Claude Sonnet 4.6",
		ContextWindow:    200_000,
		DefaultMaxOutput: 32_000,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "medium",
		Available:        true,
	},
	// OpenAI
	{
		ID:               "openai/gpt-6.2-astra",
		Provider:         "openai",
		Label:            "OpenAI GPT-6.2 Astra",
		ContextWindow:    1_050_000,
		DefaultMaxOutput: 128_000,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "openai/gpt-6.2-sol",
		Provider:         "openai",
		Label:            "OpenAI GPT-6.2 Sol",
		ContextWindow:    1_050_000,
		DefaultMaxOutput: 128_000,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "medium",
		Available:        true,
	},
	{
		ID:               "openai/gpt-5.4",
		Provider:         "openai",
		Label:            "OpenAI GPT-5.4",
		ContextWindow:    1_047_576,
		DefaultMaxOutput: 32_768,
		Efforts:          []string{"minimal", "low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "openai/gpt-5.3-codex",
		Provider:         "openai",
		Label:            "OpenAI GPT-5.3 Codex",
		ContextWindow:    400_000,
		DefaultMaxOutput: 128_000,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "openai/gpt-5",
		Provider:         "openai",
		Label:            "OpenAI GPT-5",
		ContextWindow:    400_000,
		DefaultMaxOutput: 32_768,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "openai/gpt-5-mini",
		Provider:         "openai",
		Label:            "OpenAI GPT-5 mini",
		ContextWindow:    400_000,
		DefaultMaxOutput: 32_768,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "medium",
		Available:        true,
	},
	{
		ID:               "openai/o3",
		Provider:         "openai",
		Label:            "OpenAI o3",
		ContextWindow:    200_000,
		DefaultMaxOutput: 32_768,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "high",
		Available:        true,
	},
	{
		ID:               "openai/o4-mini",
		Provider:         "openai",
		Label:            "OpenAI o4-mini",
		ContextWindow:    200_000,
		DefaultMaxOutput: 32_768,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "medium",
		Available:        true,
	},
	{
		ID:               "openai/gpt-4.1",
		Provider:         "openai",
		Label:            "OpenAI GPT-4.1",
		ContextWindow:    1_047_576,
		DefaultMaxOutput: 32_768,
		Efforts:          []string{"medium"},
		DefaultEffort:    "medium",
		Available:        true,
	},
	{
		ID:               "openai/gpt-4.1-mini",
		Provider:         "openai",
		Label:            "OpenAI GPT-4.1 mini",
		ContextWindow:    1_047_576,
		DefaultMaxOutput: 32_768,
		Efforts:          []string{"medium"},
		DefaultEffort:    "medium",
		Available:        true,
	},
}

// SplitProviderModel splits "local/qwen3.8-27b" into ("local", "qwen3.8-27b"), or infers provider from model slug.
func SplitProviderModel(raw string) (provName string, wireModel string) {
	clean := strings.TrimSpace(raw)
	if p, m, ok := strings.Cut(clean, "/"); ok && p != "" && m != "" {
		return strings.ToLower(p), m
	}
	low := strings.ToLower(clean)
	switch {
	case strings.HasPrefix(low, "gemini"):
		return "gemini", clean
	case strings.HasPrefix(low, "claude"):
		return "anthropic", clean
	case strings.HasPrefix(low, "qwen") || strings.HasPrefix(low, "llama") || strings.HasPrefix(low, "deepseek"):
		return "local", clean
	case strings.HasPrefix(low, "gpt-") || strings.HasPrefix(low, "chatgpt-") || strings.HasPrefix(low, "codex") ||
		strings.HasPrefix(low, "o1") || strings.HasPrefix(low, "o3") || strings.HasPrefix(low, "o4"):
		return "openai", clean
	default:
		return "gemini", clean
	}
}

func trimModelProviderPrefix(modelID, providerName string) (string, bool) {
	if providerName == "" {
		return "", false
	}
	prefix := providerName + "/"
	if len(modelID) <= len(prefix) {
		return "", false
	}
	if strings.EqualFold(modelID[:len(prefix)], prefix) {
		return modelID[len(prefix):], true
	}
	return "", false
}

// ResolveModelID canonicalizes shorthand model names (e.g. "gpt-6.2-astra" -> "openai/gpt-6.2-astra", "o3" -> "openai/o3")
// against the live catalog while preserving explicit custom provider/model IDs.
func ResolveModelID(raw string, extra ...[]ModelSpec) string {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return ""
	}
	switch strings.ToLower(clean) {
	case "astra", "gpt-astra-6.2", "gpt-6.2":
		return "openai/gpt-6.2-astra"
	case "sol", "gpt-sol-6.2":
		return "openai/gpt-6.2-sol"
	}
	// Exact ID match first so explicit "<provider>/<model>" IDs (e.g. "anthropic/claude-sonnet-4-6")
	// are not shadowed by a custom gateway's "<gateway>/anthropic/claude-sonnet-4-6" entry.
	for _, list := range extra {
		for _, m := range list {
			if strings.EqualFold(m.ID, clean) {
				return m.ID
			}
		}
	}
	for _, m := range BuiltinModels {
		if strings.EqualFold(m.ID, clean) {
			return m.ID
		}
	}
	// Shorthand match after stripping provider prefix.
	for _, list := range extra {
		for _, m := range list {
			if short, ok := trimModelProviderPrefix(m.ID, m.Provider); ok && strings.EqualFold(short, clean) {
				return m.ID
			}
		}
	}
	for _, m := range BuiltinModels {
		if short, ok := trimModelProviderPrefix(m.ID, m.Provider); ok && strings.EqualFold(short, clean) {
			return m.ID
		}
	}
	return clean
}

func LookupModel(id string, extra ...[]ModelSpec) ModelSpec {
	clean := strings.TrimSpace(id)
	// Exact ID match first (catalog overrides built-ins).
	for _, list := range extra {
		for _, m := range list {
			if strings.EqualFold(m.ID, clean) {
				return m
			}
		}
	}
	for _, m := range BuiltinModels {
		if strings.EqualFold(m.ID, clean) {
			return m
		}
	}
	// Shorthand match after stripping provider prefix.
	for _, list := range extra {
		for _, m := range list {
			if short, ok := trimModelProviderPrefix(m.ID, m.Provider); ok && strings.EqualFold(short, clean) {
				return m
			}
		}
	}
	for _, m := range BuiltinModels {
		if short, ok := trimModelProviderPrefix(m.ID, m.Provider); ok && strings.EqualFold(short, clean) {
			return m
		}
	}
	prov, _ := SplitProviderModel(clean)
	win := 262_144
	if prov == "gemini" {
		win = 1_048_576
	} else if prov == "openai" && strings.Contains(strings.ToLower(clean), "gpt-6") {
		win = 1_050_000
	}
	return ModelSpec{
		ID:               clean,
		Provider:         prov,
		Label:            clean,
		ContextWindow:    win,
		DefaultMaxOutput: 32_768,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
	}
}

func NormalizeEffort(model, effort string, catalog ...[]ModelSpec) string {
	spec := LookupModel(model, catalog...)
	eff := strings.ToLower(strings.TrimSpace(effort))
	if eff == "" {
		return spec.DefaultEffort
	}
	for _, allowed := range spec.Efforts {
		if allowed == eff {
			return eff
		}
	}
	if eff == "xhigh" {
		for _, allowed := range spec.Efforts {
			if allowed == "high" {
				return "high"
			}
		}
	}
	if eff == "minimal" {
		for _, allowed := range spec.Efforts {
			if allowed == "low" {
				return "low"
			}
		}
	}
	if len(spec.Efforts) > 0 {
		return spec.DefaultEffort
	}
	return "high"
}

func EffectiveCompactTokens(windowTokens, compactPct, compactTokens int) int {
	if windowTokens <= 0 {
		windowTokens = 1_048_576
	}
	if compactPct <= 0 || compactPct > 100 {
		compactPct = 90
	}
	byPct := (windowTokens * compactPct) / 100
	if compactTokens > 0 && compactTokens < byPct {
		return compactTokens
	}
	return byPct
}
