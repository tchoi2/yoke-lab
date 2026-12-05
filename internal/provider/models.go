package provider

import "strings"

type ModelSpec struct {
	ID               string   `json:"id"`
	Label            string   `json:"label"`
	ContextWindow    int      `json:"context_window"`
	DefaultMaxOutput int      `json:"default_max_output"`
	Efforts          []string `json:"efforts"`
	DefaultEffort    string   `json:"default_effort"`
}

var BuiltinModels = []ModelSpec{
	{
		ID:               "gemini-4-neon",
		Label:            "Gemini Neon 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
	},
	{
		ID:               "gemini-4-hydrogen",
		Label:            "Gemini Hydrogen 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
	},
	{
		ID:               "gemini-4-carbon",
		Label:            "Gemini Carbon 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "medium",
	},
	{
		ID:               "gemini-3.8-flash",
		Label:            "Gemini 3.8 Flash",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "medium",
	},
	{
		ID:               "gemini-3.5-flash-lite",
		Label:            "Gemini 3.5 Flash-Lite",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "minimal",
	},
	{
		ID:               "gemini-3.1-pro",
		Label:            "Gemini 3.1 Pro",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "high",
	},
	{
		ID:               "gemini-2.5-pro",
		Label:            "Gemini 2.5 Pro",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "high",
	},
	{
		ID:               "gemini-2.5-flash",
		Label:            "Gemini 2.5 Flash",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"minimal", "low", "medium", "high"},
		DefaultEffort:    "medium",
	},
}

func LookupModel(id string) ModelSpec {
	clean := strings.TrimSpace(id)
	for _, m := range BuiltinModels {
		if strings.EqualFold(m.ID, clean) {
			return m
		}
	}
	return ModelSpec{
		ID:               clean,
		Label:            clean,
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
	}
}

func NormalizeEffort(model, effort string) string {
	spec := LookupModel(model)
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
		return "high"
	}
	if eff == "minimal" {
		return "low"
	}
	return spec.DefaultEffort
}

// EffectiveCompactTokens returns min(window * pct / 100, compactTokens).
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
