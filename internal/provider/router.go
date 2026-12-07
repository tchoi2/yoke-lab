package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/tawl/internal/config"
)

// VerifyAPIKey performs a fast 0-token GET /models check to confirm an API key is valid before saving.
// For kind "gemini", an optional authHeader ("bearer" vs default "") selects Authorization: Bearer vs x-goog-api-key.
func VerifyAPIKey(ctx context.Context, kind, baseURL, apiKey string, authHeader ...string) error {
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" || apiKey == "__CLEAR__" {
		return nil
	}
	authMode := ""
	if len(authHeader) > 0 {
		authMode = authHeader[0]
	}
	vCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var urlStr string
	var req *http.Request
	var err error

	switch strings.ToLower(kind) {
	case "gemini":
		if baseURL == "" {
			baseURL = "https://generativelanguage.googleapis.com/v1beta"
		}
		urlStr = strings.TrimRight(baseURL, "/") + "/models?pageSize=1"
		req, err = http.NewRequestWithContext(vCtx, http.MethodGet, urlStr, nil)
		if err == nil {
			setGeminiAuthHeader(req.Header, apiKey, authMode)
		}
	case "anthropic":
		if baseURL == "" {
			baseURL = "https://api.anthropic.com"
		}
		urlStr = strings.TrimRight(baseURL, "/") + "/v1/models?limit=1"
		req, err = http.NewRequestWithContext(vCtx, http.MethodGet, urlStr, nil)
		if err == nil {
			req.Header.Set("x-api-key", apiKey)
			req.Header.Set("anthropic-version", "2023-06-01")
		}
	default:
		if baseURL == "" {
			baseURL = "https://api.openai.com/v1"
		}
		urlStr = strings.TrimRight(baseURL, "/") + "/models"
		req, err = http.NewRequestWithContext(vCtx, http.MethodGet, urlStr, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}
	}
	if err != nil {
		return err
	}

	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("network check failed (%s): %w", kind, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s rejected API key (HTTP %d): %s", kind, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// RouterProvider dispatches model calls across Gemini, Local AI Lab (llama-swap / vLLM),
// Anthropic Claude, OpenAI, and any custom [[providers]] / [[models]] configured in config.toml.
type RouterProvider struct {
	initCfg config.Config
	gemini  *GeminiProvider
	local   *OpenAIProvider
	openai  *OpenAIProvider
	anth    *AnthropicProvider
	custom  map[string]Provider

	mu              sync.Mutex
	cachedLocal     []ModelSpec
	cachedLocalOK   bool
	cachedLocalTime time.Time
}

func NewRouter(cfg config.Config) *RouterProvider {
	r := &RouterProvider{
		initCfg: cfg,
		gemini:  NewGeminiProvider(cfg.GeminiAPIKey, cfg.GeminiBase, cfg.GeminiAuth),
		local: NewOpenAIProvider("local", cfg.LocalBase, func() string {
			if c, err := config.Load(""); err == nil && c.LocalAPIKey != "" {
				return c.LocalAPIKey
			}
			return cfg.LocalAPIKey
		}, true),
		openai: NewOpenAIProvider("openai", cfg.OpenAIBase, func() string {
			if c, err := config.Load(""); err == nil && c.OpenAIAPIKey != "" {
				return c.OpenAIAPIKey
			}
			return cfg.OpenAIAPIKey
		}, false),
		anth: NewAnthropicProvider(cfg.AnthropicBase, func() string {
			if c, err := config.Load(""); err == nil && c.AnthropicAPIKey != "" {
				return c.AnthropicAPIKey
			}
			return cfg.AnthropicAPIKey
		}),
		custom: make(map[string]Provider),
	}
	for _, pc := range cfg.Providers {
		name := strings.ToLower(strings.TrimSpace(pc.Name))
		if name == "" {
			continue
		}
		pcCopy := pc
		keyFn := func() string {
			if live, err := config.Load(""); err == nil {
				for _, lp := range live.Providers {
					if strings.EqualFold(lp.Name, pcCopy.Name) && lp.APIKey != "" {
						return lp.APIKey
					}
				}
			}
			return pcCopy.APIKey
		}
		switch strings.ToLower(pc.Kind) {
		case "gemini":
			r.custom[name] = NewGeminiProvider(pc.APIKey, pc.BaseURL, pc.Auth)
		case "anthropic":
			r.custom[name] = NewAnthropicProvider(pc.BaseURL, keyFn)
		default:
			isLoc := strings.Contains(pc.BaseURL, "127.0.0.1") || strings.Contains(pc.BaseURL, "localhost") || strings.Contains(pc.BaseURL, "192.168.")
			r.custom[name] = NewOpenAIProvider(name, pc.BaseURL, keyFn, isLoc)
		}
	}
	return r
}

func (r *RouterProvider) liveConfig() config.Config {
	if c, err := config.Load(""); err == nil {
		if len(c.Models) == 0 && len(r.initCfg.Models) > 0 {
			c.Models = r.initCfg.Models
		}
		if len(c.Providers) == 0 && len(r.initCfg.Providers) > 0 {
			c.Providers = r.initCfg.Providers
		}
		return c
	}
	return r.initCfg
}

func (r *RouterProvider) probeLocalModels() ([]ModelSpec, bool) {
	r.mu.Lock()
	if time.Since(r.cachedLocalTime) < 15*time.Second {
		specs, ok := r.cachedLocal, r.cachedLocalOK
		r.mu.Unlock()
		return specs, ok
	}
	r.mu.Unlock()

	specs, err := r.local.DiscoverModels(context.Background())
	ok := err == nil && len(specs) > 0

	r.mu.Lock()
	if !ok && r.cachedLocalOK && time.Since(r.cachedLocalTime) < 5*time.Minute {
		// Retain last-known local GPU models across transient poll timeouts so catalogs don't flap.
		specs, ok = r.cachedLocal, r.cachedLocalOK
		r.mu.Unlock()
		return specs, ok
	}
	r.cachedLocal = specs
	r.cachedLocalOK = ok
	r.cachedLocalTime = time.Now()
	r.mu.Unlock()
	return specs, ok
}

func (r *RouterProvider) CatalogModels() []ModelSpec {
	cfg := r.liveConfig()
	localSpecs, localOK := r.probeLocalModels()

	hasGemini := cfg.GeminiAPIKey != "" || r.initCfg.GeminiAPIKey != ""
	hasAnthropic := cfg.AnthropicAPIKey != "" || r.initCfg.AnthropicAPIKey != ""
	hasOpenAI := cfg.OpenAIAPIKey != "" || r.initCfg.OpenAIAPIKey != ""

	var out []ModelSpec
	seen := make(map[string]bool)

	// 1. Live discovered Local AI Lab models first if reachable
	if localOK {
		for _, m := range localSpecs {
			seen[strings.ToLower(m.ID)] = true
			out = append(out, m)
		}
	}

	// 2. User-defined [[models]] from config.toml
	for _, cm := range cfg.Models {
		if strings.TrimSpace(cm.ID) == "" {
			continue
		}
		prov := strings.ToLower(strings.TrimSpace(cm.Provider))
		if prov == "" {
			prov, _ = SplitProviderModel(cm.ID)
		}
		id := cm.ID
		win := cm.ContextWindow
		if win <= 0 {
			win = 262_144
		}
		maxOut := cm.DefaultMaxOutput
		if maxOut <= 0 {
			maxOut = 32_768
		}
		effs := cm.Efforts
		if len(effs) == 0 {
			effs = []string{"low", "medium", "high"}
		}
		defEff := cm.DefaultEffort
		if defEff == "" {
			defEff = effs[len(effs)-1]
		}
		lbl := cm.Label
		if lbl == "" {
			lbl = cm.ID
		}
		seen[strings.ToLower(id)] = true
		out = append(out, ModelSpec{
			ID:               id,
			Provider:         prov,
			Label:            lbl,
			ContextWindow:    win,
			DefaultMaxOutput: maxOut,
			Efforts:          effs,
			DefaultEffort:    defEff,
			Available:        true,
		})
	}

	// 3. Built-in Gemini, Anthropic, OpenAI (and fallback Local) catalog
	for _, bm := range BuiltinModels {
		if bm.Provider == "local" && localOK {
			continue // Already populated from live /v1/models discovery!
		}
		if seen[strings.ToLower(bm.ID)] {
			continue
		}
		m := bm
		switch m.Provider {
		case "local":
			m.Available = localOK
		case "gemini":
			m.Available = hasGemini
		case "anthropic":
			m.Available = hasAnthropic
		case "openai":
			m.Available = hasOpenAI
		}
		out = append(out, m)
	}
	return out
}

func (r *RouterProvider) ProviderStatuses() []ProviderStatus {
	cfg := r.liveConfig()
	localSpecs, localOK := r.probeLocalModels()
	localDetail := "offline"
	if localOK {
		var names []string
		for _, s := range localSpecs {
			names = append(names, strings.TrimPrefix(s.ID, "local/"))
		}
		localDetail = "online (" + strings.Join(names, ", ") + ")"
	}

	statuses := []ProviderStatus{
		{
			Name:       "local",
			Kind:       "openai",
			BaseURL:    cfg.LocalBase,
			Configured: localOK,
			Detail:     localDetail,
		},
		{
			Name:       "gemini",
			Kind:       "gemini",
			BaseURL:    cfg.GeminiBase,
			Configured: cfg.GeminiAPIKey != "" || r.initCfg.GeminiAPIKey != "",
		},
		{
			Name:       "anthropic",
			Kind:       "anthropic",
			BaseURL:    cfg.AnthropicBase,
			Configured: cfg.AnthropicAPIKey != "" || r.initCfg.AnthropicAPIKey != "",
		},
		{
			Name:       "openai",
			Kind:       "openai",
			BaseURL:    cfg.OpenAIBase,
			Configured: cfg.OpenAIAPIKey != "" || r.initCfg.OpenAIAPIKey != "",
		},
	}
	for _, cp := range cfg.Providers {
		statuses = append(statuses, ProviderStatus{
			Name:       cp.Name,
			Kind:       cp.Kind,
			BaseURL:    cp.BaseURL,
			Configured: cp.APIKey != "" || strings.Contains(cp.BaseURL, "127.0.0.1") || strings.Contains(cp.BaseURL, "192.168."),
		})
	}
	return statuses
}

// PreferredModel picks the configured default if its provider is ready, or falls back automatically
// to a live ready provider (e.g. Local AI Lab `local/qwen3.8-27b` when GEMINI_API_KEY is not set!).
func (r *RouterProvider) PreferredModel(configured string) string {
	cfg := r.liveConfig()
	if configured == "" {
		configured = cfg.Model
	}
	provName, _ := SplitProviderModel(configured)
	hasGemini := cfg.GeminiAPIKey != "" || r.initCfg.GeminiAPIKey != ""
	hasAnthropic := cfg.AnthropicAPIKey != "" || r.initCfg.AnthropicAPIKey != ""
	hasOpenAI := cfg.OpenAIAPIKey != "" || r.initCfg.OpenAIAPIKey != ""

	switch provName {
	case "gemini":
		if hasGemini {
			return configured
		}
	case "anthropic":
		if hasAnthropic {
			return configured
		}
	case "openai":
		if hasOpenAI {
			return configured
		}
	default:
		return configured
	}

	// Configured provider has no API key yet — pick the best available live provider!
	if localSpecs, localOK := r.probeLocalModels(); localOK && len(localSpecs) > 0 {
		return localSpecs[0].ID // Loaded local GPU model comes first (e.g. local/qwen3.8-27b ●)!
	}
	if hasGemini {
		return "gemini-4-neon"
	}
	if hasAnthropic {
		return "anthropic/claude-sonnet-4-6"
	}
	if hasOpenAI {
		return "openai/gpt-6.2-astra"
	}
	return configured
}

func (r *RouterProvider) ContextWindow(model string) int {
	return LookupModel(model, r.CatalogModels()).ContextWindow
}

func (r *RouterProvider) resolveDriver(model string) Provider {
	spec := LookupModel(model, r.CatalogModels())
	provName := strings.ToLower(spec.Provider)
	if p, _, ok := strings.Cut(strings.TrimSpace(model), "/"); ok && p != "" {
		provName = strings.ToLower(p)
	}
	if customDrv, ok := r.custom[provName]; ok {
		return customDrv
	}
	switch provName {
	case "local":
		return r.local
	case "anthropic":
		return r.anth
	case "openai":
		return r.openai
	default:
		return r.gemini
	}
}

func (r *RouterProvider) GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error) {
	drv := r.resolveDriver(req.Model)
	return drv.GenerateStream(ctx, req, cb)
}
