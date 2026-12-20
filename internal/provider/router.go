package provider

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/config"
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

const (
	localDiscoveryFreshTTL  = 15 * time.Second
	localDiscoveryStaleTTL  = 5 * time.Minute
	customDiscoveryFreshTTL = 60 * time.Second
	customDiscoveryStaleTTL = 5 * time.Minute
)

type cachedDiscovery struct {
	models      []ModelSpec
	ok          bool
	lastAttempt time.Time
	lastSuccess time.Time
	baseURL     string
	hadKey      bool
}

type customDriverMeta struct {
	kind      string
	baseURL   string
	modelsURL string
	auth      string
}

func isLocalProviderURL(rawURL string) bool {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return false
	}
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		host := strings.ToLower(u.Hostname())
		if host == "localhost" {
			return true
		}
		if ip := net.ParseIP(host); ip != nil {
			return ip.IsLoopback() || strings.HasPrefix(host, "192.168.")
		}
		return false
	}
	return strings.Contains(raw, "127.0.0.1") || strings.Contains(raw, "localhost") || strings.Contains(raw, "192.168.")
}

func resolveCustomProviderKey(pc config.ProviderConfig, fallbackProviders []config.ProviderConfig) string {
	if k := strings.TrimSpace(pc.APIKey); k != "" {
		return k
	}
	if envName := strings.TrimSpace(pc.APIKeyEnv); envName != "" {
		if k := strings.TrimSpace(os.Getenv(envName)); k != "" {
			return k
		}
	}
	for _, fp := range fallbackProviders {
		if strings.EqualFold(strings.TrimSpace(fp.Name), strings.TrimSpace(pc.Name)) {
			if k := strings.TrimSpace(fp.APIKey); k != "" {
				return k
			}
			if envName := strings.TrimSpace(fp.APIKeyEnv); envName != "" {
				if k := strings.TrimSpace(os.Getenv(envName)); k != "" {
					return k
				}
			}
		}
	}
	return ""
}

func cloneModelSpecs(in []ModelSpec) []ModelSpec {
	if len(in) == 0 {
		return nil
	}
	out := make([]ModelSpec, len(in))
	for i, m := range in {
		if len(m.Efforts) > 0 {
			eff := make([]string, len(m.Efforts))
			copy(eff, m.Efforts)
			m.Efforts = eff
		}
		out[i] = m
	}
	return out
}

// RouterProvider dispatches model calls across Gemini, Local AI Lab (llama-swap / vLLM),
// Anthropic Claude, OpenAI, and any custom [[providers]] / [[models]] configured in config.toml.
type RouterProvider struct {
	initCfg config.Config
	gemini  *GeminiProvider
	local   *OpenAIProvider
	openai  *OpenAIProvider
	anth    *AnthropicProvider
	agy     *AgyCLIProvider
	nowFn   func() time.Time

	mu              sync.Mutex
	custom          map[string]Provider
	customMeta      map[string]customDriverMeta
	customCache     map[string]cachedDiscovery
	customInFlight  map[string]chan struct{}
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
		nowFn:          time.Now,
		custom:         make(map[string]Provider),
		customMeta:     make(map[string]customDriverMeta),
		customCache:    make(map[string]cachedDiscovery),
		customInFlight: make(map[string]chan struct{}),
	}
	r.agy = NewAgyCLIProvider(func() bool {
		live := r.liveConfig()
		if live.AILab.Enabled && live.AILab.LocalOnly {
			return false
		}
		if r.initCfg.AILab.Enabled && r.initCfg.AILab.LocalOnly {
			return false
		}
		if live.AILab.Enabled && strings.TrimSpace(live.AILab.AgyRunnerSocket) != "" {
			return true
		}
		if r.initCfg.AILab.Enabled && strings.TrimSpace(r.initCfg.AILab.AgyRunnerSocket) != "" {
			return true
		}
		return live.AgyUseHostOAuth || r.initCfg.AgyUseHostOAuth
	})
	r.agy.RunnerSocketFn = func() string {
		live := r.liveConfig()
		if live.AILab.Enabled && !live.AILab.LocalOnly && strings.TrimSpace(live.AILab.AgyRunnerSocket) != "" {
			return strings.TrimSpace(live.AILab.AgyRunnerSocket)
		}
		if r.initCfg.AILab.Enabled && !r.initCfg.AILab.LocalOnly && strings.TrimSpace(r.initCfg.AILab.AgyRunnerSocket) != "" {
			return strings.TrimSpace(r.initCfg.AILab.AgyRunnerSocket)
		}
		return ""
	}
	for _, pc := range cfg.Providers {
		r.getOrCreateCustomDriver(pc)
	}
	return r
}

func (r *RouterProvider) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func (r *RouterProvider) buildCustomDriver(name string, pc config.ProviderConfig) Provider {
	pcCopy := pc
	keyFn := func() string {
		if live, err := config.Load(""); err == nil {
			for _, lp := range live.Providers {
				if strings.EqualFold(strings.TrimSpace(lp.Name), strings.TrimSpace(pcCopy.Name)) {
					if k := resolveCustomProviderKey(lp, nil); k != "" {
						return k
					}
				}
			}
		}
		return resolveCustomProviderKey(pcCopy, r.initCfg.Providers)
	}
	switch strings.ToLower(strings.TrimSpace(pc.Kind)) {
	case "gemini":
		return NewGeminiProvider(resolveCustomProviderKey(pc, r.initCfg.Providers), pc.BaseURL, pc.Auth)
	case "anthropic":
		return NewAnthropicProvider(pc.BaseURL, keyFn)
	default:
		isLoc := isLocalProviderURL(pc.BaseURL) &&
			strings.TrimSpace(pc.APIKey) == "" &&
			strings.TrimSpace(pc.APIKeyEnv) == "" &&
			strings.TrimSpace(pc.ModelsURL) == ""
		drv := NewOpenAIProvider(name, pc.BaseURL, keyFn, isLoc)
		drv.SetModelsURL(pc.ModelsURL)
		return drv
	}
}

func (r *RouterProvider) getOrCreateCustomDriver(pc config.ProviderConfig) Provider {
	name := strings.ToLower(strings.TrimSpace(pc.Name))
	if name == "" {
		return nil
	}
	wantMeta := customDriverMeta{
		kind:      strings.ToLower(strings.TrimSpace(pc.Kind)),
		baseURL:   strings.TrimRight(strings.TrimSpace(pc.BaseURL), "/"),
		modelsURL: strings.TrimSpace(pc.ModelsURL),
		auth:      strings.TrimSpace(pc.Auth),
	}
	r.mu.Lock()
	if drv, ok := r.custom[name]; ok && r.customMeta[name] == wantMeta {
		r.mu.Unlock()
		return drv
	}
	drv := r.buildCustomDriver(name, pc)
	r.custom[name] = drv
	r.customMeta[name] = wantMeta
	r.mu.Unlock()
	return drv
}

func (r *RouterProvider) customDriver(name string) (Provider, bool) {
	r.mu.Lock()
	drv, ok := r.custom[name]
	r.mu.Unlock()
	if ok {
		return drv, true
	}
	cfg := r.liveConfig()
	for _, pc := range cfg.Providers {
		if strings.EqualFold(strings.TrimSpace(pc.Name), name) {
			if d := r.getOrCreateCustomDriver(pc); d != nil {
				return d, true
			}
		}
	}
	return nil, false
}

func (r *RouterProvider) liveConfig() config.Config {
	if c, err := config.Load(""); err == nil {
		if len(c.Models) == 0 && len(r.initCfg.Models) > 0 {
			c.Models = r.initCfg.Models
		}
		if len(c.Providers) == 0 && len(r.initCfg.Providers) > 0 {
			c.Providers = r.initCfg.Providers
		}
		if r.initCfg.Model != "" && os.Getenv("YOKE_MODEL") == "" {
			if _, statErr := os.Stat(config.DefaultConfigPath()); statErr != nil {
				c.Model = r.initCfg.Model
			}
		}
		return c
	}
	return r.initCfg
}

func (r *RouterProvider) probeLocalModels() ([]ModelSpec, bool) {
	now := r.now()
	r.mu.Lock()
	if !r.cachedLocalTime.IsZero() && now.Sub(r.cachedLocalTime) < localDiscoveryFreshTTL {
		specs, ok := cloneModelSpecs(r.cachedLocal), r.cachedLocalOK
		r.mu.Unlock()
		return specs, ok
	}
	r.mu.Unlock()

	specs, err := r.local.DiscoverModels(context.Background())
	ok := err == nil && len(specs) > 0

	finishNow := r.now()
	r.mu.Lock()
	if !ok && r.cachedLocalOK && !r.cachedLocalTime.IsZero() && finishNow.Sub(r.cachedLocalTime) < localDiscoveryStaleTTL {
		// Retain last-known local GPU models across transient poll timeouts so catalogs don't flap.
		specs, ok = cloneModelSpecs(r.cachedLocal), r.cachedLocalOK
		r.mu.Unlock()
		return specs, ok
	}
	r.cachedLocal = cloneModelSpecs(specs)
	r.cachedLocalOK = ok
	r.cachedLocalTime = finishNow
	r.mu.Unlock()
	return cloneModelSpecs(specs), ok
}

func (r *RouterProvider) probeCustomProvider(pc config.ProviderConfig, apiKey string) ([]ModelSpec, bool) {
	name := strings.ToLower(strings.TrimSpace(pc.Name))
	if name == "" || !pc.ShouldDiscoverModels() {
		return nil, false
	}
	hasKey := strings.TrimSpace(apiKey) != ""
	isLocal := isLocalProviderURL(pc.BaseURL)
	if !hasKey && !isLocal {
		return nil, false
	}
	baseURL := strings.TrimRight(strings.TrimSpace(pc.BaseURL), "/")

	for {
		now := r.now()
		r.mu.Lock()
		if entry, ok := r.customCache[name]; ok &&
			entry.baseURL == baseURL &&
			entry.hadKey == hasKey &&
			!entry.lastAttempt.IsZero() &&
			now.Sub(entry.lastAttempt) < customDiscoveryFreshTTL {
			specs, freshOK := cloneModelSpecs(entry.models), entry.ok
			r.mu.Unlock()
			return specs, freshOK
		}
		if waitCh, busy := r.customInFlight[name]; busy {
			r.mu.Unlock()
			<-waitCh
			continue
		}
		doneCh := make(chan struct{})
		r.customInFlight[name] = doneCh
		r.mu.Unlock()

		runProbe := func() ([]ModelSpec, bool) {
			defer func() {
				r.mu.Lock()
				delete(r.customInFlight, name)
				close(doneCh)
				r.mu.Unlock()
			}()

			drv := r.getOrCreateCustomDriver(pc)
			oai, ok := drv.(*OpenAIProvider)
			if !ok {
				return nil, false
			}

			specs, err := oai.DiscoverModels(context.Background())
			if err == nil {
				for i := range specs {
					specs[i].Available = hasKey || isLocal
				}
			}

			finishNow := r.now()
			r.mu.Lock()
			defer r.mu.Unlock()
			if err == nil {
				entry := cachedDiscovery{
					models:      cloneModelSpecs(specs),
					ok:          len(specs) > 0,
					lastAttempt: finishNow,
					lastSuccess: finishNow,
					baseURL:     baseURL,
					hadKey:      hasKey,
				}
				r.customCache[name] = entry
				return cloneModelSpecs(entry.models), entry.ok
			}

			if prev, hasPrev := r.customCache[name]; hasPrev &&
				prev.ok &&
				prev.baseURL == baseURL &&
				prev.hadKey == hasKey &&
				!prev.lastSuccess.IsZero() &&
				finishNow.Sub(prev.lastSuccess) < customDiscoveryStaleTTL {
				// Stale-while-error fallback: retain last-known models up to 5m from lastSuccess
				// while advancing lastAttempt so UI/API requests don't re-stall for 60s.
				prev.lastAttempt = finishNow
				r.customCache[name] = prev
				return cloneModelSpecs(prev.models), true
			}

			r.customCache[name] = cachedDiscovery{
				models:      nil,
				ok:          false,
				lastAttempt: finishNow,
				baseURL:     baseURL,
				hadKey:      hasKey,
			}
			return nil, false
		}
		return runProbe()
	}
}

func (r *RouterProvider) probeCustomModels(cfg config.Config) (map[string][]ModelSpec, []ModelSpec) {
	type probeTarget struct {
		name   string
		pc     config.ProviderConfig
		apiKey string
	}
	var targets []probeTarget
	seenProv := make(map[string]bool)
	for _, pc := range cfg.Providers {
		name := strings.ToLower(strings.TrimSpace(pc.Name))
		if name == "" || seenProv[name] || !pc.ShouldDiscoverModels() {
			continue
		}
		seenProv[name] = true
		apiKey := resolveCustomProviderKey(pc, r.initCfg.Providers)
		if apiKey == "" && !isLocalProviderURL(pc.BaseURL) {
			continue
		}
		targets = append(targets, probeTarget{name: name, pc: pc, apiKey: apiKey})
	}
	if len(targets) == 0 {
		return nil, nil
	}

	results := make([][]ModelSpec, len(targets))
	if len(targets) == 1 {
		if specs, ok := r.probeCustomProvider(targets[0].pc, targets[0].apiKey); ok {
			results[0] = specs
		}
	} else {
		var wg sync.WaitGroup
		wg.Add(len(targets))
		for i, t := range targets {
			go func(idx int, tgt probeTarget) {
				defer wg.Done()
				if specs, ok := r.probeCustomProvider(tgt.pc, tgt.apiKey); ok {
					results[idx] = specs
				}
			}(i, t)
		}
		wg.Wait()
	}

	byProvider := make(map[string][]ModelSpec, len(targets))
	var flat []ModelSpec
	for i, t := range targets {
		if len(results[i]) == 0 {
			continue
		}
		byProvider[t.name] = results[i]
		flat = append(flat, results[i]...)
	}
	sort.SliceStable(flat, func(i, j int) bool {
		li := strings.ToLower(flat[i].ID)
		lj := strings.ToLower(flat[j].ID)
		if li != lj {
			return li < lj
		}
		return flat[i].ID < flat[j].ID
	})
	return byProvider, flat
}

func (r *RouterProvider) CatalogModels() []ModelSpec {
	cfg := r.liveConfig()

	var (
		localSpecs  []ModelSpec
		localOK     bool
		customSpecs []ModelSpec
	)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, customSpecs = r.probeCustomModels(cfg)
	}()
	localSpecs, localOK = r.probeLocalModels()
	wg.Wait()

	hasGemini := cfg.GeminiAPIKey != "" || r.initCfg.GeminiAPIKey != ""
	hasAnthropic := cfg.AnthropicAPIKey != "" || r.initCfg.AnthropicAPIKey != ""
	hasOpenAI := cfg.OpenAIAPIKey != "" || r.initCfg.OpenAIAPIKey != ""

	var out []ModelSpec
	seen := make(map[string]bool)

	// 1. User-defined [[models]] from config.toml FIRST so explicit labels,
	// context windows, and efforts override discovered metadata for the same ID.
	for _, cm := range cfg.Models {
		id := strings.TrimSpace(cm.ID)
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if seen[key] {
			continue
		}
		prov := strings.ToLower(strings.TrimSpace(cm.Provider))
		if prov == "" {
			prov, _ = SplitProviderModel(id)
		}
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
			lbl = id
		}
		seen[key] = true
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

	// 2. Live discovered Local AI Lab models if reachable
	if localOK {
		for _, m := range localSpecs {
			key := strings.ToLower(m.ID)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, m)
		}
	}

	// 3. Dynamically discovered custom OpenAI-compatible [[providers]] models
	for _, m := range customSpecs {
		key := strings.ToLower(m.ID)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}

	// 3.5. Subscription-backed headless Antigravity CLI (agy/*) models when enabled
	agyViaRunner := (cfg.AILab.Enabled && !cfg.AILab.LocalOnly && strings.TrimSpace(cfg.AILab.AgyRunnerSocket) != "") ||
		(r.initCfg.AILab.Enabled && !r.initCfg.AILab.LocalOnly && strings.TrimSpace(r.initCfg.AILab.AgyRunnerSocket) != "")
	if cfg.AgyUseHostOAuth || r.initCfg.AgyUseHostOAuth || agyViaRunner {
		agyReady, _ := r.agy.IsReady()
		for _, am := range AgyBuiltinModels {
			key := strings.ToLower(am.ID)
			if seen[key] {
				continue
			}
			seen[key] = true
			m := am
			m.Available = agyReady
			out = append(out, m)
		}
	}

	// 4. Built-in Gemini, Anthropic, OpenAI (and fallback Local) catalog
	for _, bm := range BuiltinModels {
		if bm.Provider == "local" && localOK {
			continue // Already populated from live /v1/models discovery!
		}
		key := strings.ToLower(bm.ID)
		if seen[key] {
			continue
		}
		seen[key] = true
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
	var (
		localSpecs []ModelSpec
		localOK    bool
		customByP  map[string][]ModelSpec
	)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		customByP, _ = r.probeCustomModels(cfg)
	}()
	localSpecs, localOK = r.probeLocalModels()
	wg.Wait()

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
	agyViaRunner := (cfg.AILab.Enabled && !cfg.AILab.LocalOnly && strings.TrimSpace(cfg.AILab.AgyRunnerSocket) != "") ||
		(r.initCfg.AILab.Enabled && !r.initCfg.AILab.LocalOnly && strings.TrimSpace(r.initCfg.AILab.AgyRunnerSocket) != "")
	if cfg.AgyUseHostOAuth || r.initCfg.AgyUseHostOAuth || agyViaRunner {
		agyOK, agyDetail := r.agy.IsReady()
		statuses = append(statuses, ProviderStatus{
			Name:       "agy",
			Kind:       "agy",
			BaseURL:    "agy://oauth",
			Configured: agyOK,
			Detail:     agyDetail,
		})
	}
	for _, cp := range cfg.Providers {
		name := strings.ToLower(strings.TrimSpace(cp.Name))
		kind := strings.TrimSpace(cp.Kind)
		if kind == "" {
			kind = "openai"
		}
		hasKey := resolveCustomProviderKey(cp, r.initCfg.Providers) != ""
		configured := hasKey || isLocalProviderURL(cp.BaseURL)
		detail := ""
		if specs := customByP[name]; len(specs) > 0 {
			if len(specs) <= 4 {
				names := make([]string, 0, len(specs))
				for _, s := range specs {
					if short, ok := trimModelProviderPrefix(s.ID, name); ok {
						names = append(names, short)
					} else {
						names = append(names, s.ID)
					}
				}
				detail = "online (" + strings.Join(names, ", ") + ")"
			} else {
				detail = fmt.Sprintf("online (%d models)", len(specs))
			}
		}
		statuses = append(statuses, ProviderStatus{
			Name:       cp.Name,
			Kind:       kind,
			BaseURL:    cp.BaseURL,
			Configured: configured,
			Detail:     detail,
		})
	}
	return statuses
}

func (r *RouterProvider) customProviderConfig(cfg config.Config, provName string) (config.ProviderConfig, bool) {
	for _, pc := range cfg.Providers {
		if strings.EqualFold(strings.TrimSpace(pc.Name), provName) {
			return pc, true
		}
	}
	for _, pc := range r.initCfg.Providers {
		if strings.EqualFold(strings.TrimSpace(pc.Name), provName) {
			return pc, true
		}
	}
	return config.ProviderConfig{}, false
}

func (r *RouterProvider) isCustomProviderReady(cfg config.Config, provName string) (ready bool, exists bool) {
	pc, ok := r.customProviderConfig(cfg, provName)
	if !ok {
		return false, false
	}
	hasKey := resolveCustomProviderKey(pc, r.initCfg.Providers) != ""
	return hasKey || isLocalProviderURL(pc.BaseURL), true
}

// PreferredModel picks the configured default if its provider is ready, or falls back automatically
// to a live ready provider (e.g. Local AI Lab, built-in cloud, or configured custom provider).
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
		if ready, _ := r.isCustomProviderReady(cfg, "gemini"); hasGemini || ready {
			return configured
		}
	case "anthropic":
		if ready, _ := r.isCustomProviderReady(cfg, "anthropic"); hasAnthropic || ready {
			return configured
		}
	case "openai":
		if ready, _ := r.isCustomProviderReady(cfg, "openai"); hasOpenAI || ready {
			return configured
		}
	case "local":
		return configured
	case "agy":
		if ok, _ := r.agy.IsReady(); ok {
			return configured
		}
	default:
		ready, exists := r.isCustomProviderReady(cfg, provName)
		if ready || !exists {
			return configured
		}
	}

	// Configured provider has no API key yet — pick the best available live provider!
	if localSpecs, localOK := r.probeLocalModels(); localOK && len(localSpecs) > 0 {
		return localSpecs[0].ID // Loaded local GPU model comes first (e.g. local/qwen3.8-27b ●)!
	}
	if ok, _ := r.agy.IsReady(); ok {
		return "agy/gemini-4-neon"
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
	for _, cm := range cfg.Models {
		id := strings.TrimSpace(cm.ID)
		if id == "" {
			continue
		}
		p := strings.ToLower(strings.TrimSpace(cm.Provider))
		if p == "" {
			p, _ = SplitProviderModel(id)
		}
		if ready, exists := r.isCustomProviderReady(cfg, p); exists && ready {
			return id
		}
	}
	if _, customSpecs := r.probeCustomModels(cfg); len(customSpecs) > 0 {
		for _, m := range customSpecs {
			if short, ok := trimModelProviderPrefix(m.ID, m.Provider); ok && strings.EqualFold(short, configured) {
				return m.ID
			}
		}
		return customSpecs[0].ID
	}
	return configured
}

func (r *RouterProvider) ContextWindow(model string) int {
	return LookupModel(model, r.CatalogModels()).ContextWindow
}

func (r *RouterProvider) resolveDriver(model string) Provider {
	if p, _, ok := strings.Cut(strings.TrimSpace(model), "/"); ok && p != "" {
		provName := strings.ToLower(p)
		if customDrv, ok := r.customDriver(provName); ok {
			return customDrv
		}
		switch provName {
		case "local":
			return r.local
		case "agy":
			return r.agy
		case "anthropic":
			return r.anth
		case "openai":
			return r.openai
		case "gemini":
			return r.gemini
		}
	}
	spec := LookupModel(model, r.CatalogModels())
	provName := strings.ToLower(spec.Provider)
	if customDrv, ok := r.customDriver(provName); ok {
		return customDrv
	}
	switch provName {
	case "local":
		return r.local
	case "agy":
		return r.agy
	case "anthropic":
		return r.anth
	case "openai":
		return r.openai
	default:
		return r.gemini
	}
}

func (r *RouterProvider) ClassifyModelPricing(ctx context.Context, model string) (PricingKind, string) {
	drv := r.resolveDriver(model)
	return ClassifyModelPricing(ctx, drv, model)
}

func (r *RouterProvider) GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error) {
	drv := r.resolveDriver(req.Model)
	return drv.GenerateStream(ctx, req, cb)
}
