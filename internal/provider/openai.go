package provider

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/store"
)

func isOpenAIReasoningModel(wireModel string) bool {
	low := strings.ToLower(strings.TrimSpace(wireModel))
	return strings.HasPrefix(low, "o1") ||
		strings.HasPrefix(low, "o3") ||
		strings.HasPrefix(low, "o4") ||
		strings.HasPrefix(low, "gpt-5") ||
		strings.HasPrefix(low, "gpt-6") ||
		strings.Contains(low, "codex")
}

func useOpenAIResponsesAPI(wireModel string) bool {
	low := strings.ToLower(strings.TrimSpace(wireModel))
	return strings.HasPrefix(low, "gpt-6") ||
		strings.Contains(low, "codex") ||
		strings.HasSuffix(low, "-pro")
}

// normalizeOAICallID guarantees OpenAI's strict <= 40-char tool_call_id constraint even when switching mid-session from another provider.
func normalizeOAICallID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return "call_" + uuid.NewString()[:8]
	}
	if len(id) <= 40 {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return id[:24] + "_" + hex.EncodeToString(sum[:])[:15]
}

func estimateOpenAICostUSD(wireModel string, inTok, cachedTok, outTok int) float64 {
	cost, _ := estimateOpenAICost(wireModel, inTok, cachedTok, outTok)
	return cost
}

// EstimateCatalogCostUSD computes an estimated USD cost for known priced models
// across the model catalog (Gemini, Claude, OpenAI). Unrecognized or unpriced
// models return (0.0, false) so callers can mark the turn CostUntracked.
func EstimateCatalogCostUSD(model string, inputTokens, cachedTokens, outputTokens int64) (float64, bool) {
	if inputTokens < 0 {
		inputTokens = 0
	}
	if cachedTokens < 0 {
		cachedTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	return estimateOpenAICost(model, int(inputTokens), int(cachedTokens), int(outputTokens))
}

// estimateOpenAICost computes an estimated USD cost for known priced model families.
// Unrecognized/self-hosted model names return (0.0, false) instead of fabricating GPT-4.1 rates.
func estimateOpenAICost(wireModel string, inTok, cachedTok, outTok int) (float64, bool) {
	low := strings.ToLower(strings.TrimSpace(wireModel))
	// Strip optional leading gateway vendor segment (e.g. "openai/gpt-5.4", "anthropic/claude-sonnet-4-6", "google/gemini-2.5-pro", "gemini/gemini-2.5-pro").
	for _, prefix := range []string{"openai/", "anthropic/", "google/", "gemini/", "vertex/", "azure/"} {
		if strings.HasPrefix(low, prefix) {
			low = strings.TrimPrefix(low, prefix)
			break
		}
	}

	var inRate, cachedRate, outRate float64
	switch {
	case strings.Contains(low, "6.2-astra") || strings.Contains(low, "6-astra"):
		inRate, cachedRate, outRate = 8.00, 0.40, 40.00
	case strings.Contains(low, "6.2-sol") || strings.Contains(low, "6.1-sol") || strings.Contains(low, "6-sol"):
		inRate, cachedRate, outRate = 2.00, 0.10, 10.00
	case strings.HasPrefix(low, "gpt-5.4") && !strings.Contains(low, "mini") && !strings.Contains(low, "nano"):
		inRate, cachedRate, outRate = 2.50, 0.625, 10.00
	case strings.HasPrefix(low, "gpt-5") && (strings.Contains(low, "mini") || strings.Contains(low, "nano")):
		inRate, cachedRate, outRate = 0.40, 0.10, 1.60
	case strings.HasPrefix(low, "gpt-5"):
		inRate, cachedRate, outRate = 1.25, 0.125, 10.00
	case (strings.HasPrefix(low, "gpt-4.1") || strings.HasPrefix(low, "gpt-4o") ||
		strings.HasPrefix(low, "o1") || strings.HasPrefix(low, "o3") || strings.HasPrefix(low, "o4")) &&
		(strings.Contains(low, "mini") || strings.Contains(low, "nano")):
		inRate, cachedRate, outRate = 0.40, 0.10, 1.60
	case strings.HasPrefix(low, "o1"):
		inRate, cachedRate, outRate = 15.00, 7.50, 60.00
	case strings.HasPrefix(low, "gpt-4.1") || strings.HasPrefix(low, "gpt-4o") ||
		strings.HasPrefix(low, "o3") || strings.HasPrefix(low, "o4") ||
		strings.HasPrefix(low, "chatgpt-4o") || strings.HasPrefix(low, "codex"):
		inRate, cachedRate, outRate = 2.00, 0.50, 8.00
	case strings.HasPrefix(low, "claude-opus") || strings.Contains(low, "claude-3-opus"):
		inRate, cachedRate, outRate = 15.00, 1.50, 75.00
	case strings.HasPrefix(low, "claude-haiku") || strings.Contains(low, "claude-3-5-haiku") || strings.Contains(low, "claude-3-haiku"):
		inRate, cachedRate, outRate = 0.80, 0.08, 4.00
	case strings.HasPrefix(low, "claude-sonnet") || strings.HasPrefix(low, "claude-"):
		inRate, cachedRate, outRate = 3.00, 0.30, 15.00
	case strings.HasPrefix(low, "gemini-"):
		return EstimateCostUSD(low, inTok, cachedTok, outTok), true
	default:
		return 0.0, false
	}

	uncachedIn := inTok - cachedTok
	if uncachedIn < 0 {
		uncachedIn = 0
	}
	cost := (float64(uncachedIn)/1_000_000.0)*inRate +
		(float64(cachedTok)/1_000_000.0)*cachedRate +
		(float64(outTok)/1_000_000.0)*outRate
	return cost, true
}

const defaultDiscoverTimeout = 2500 * time.Millisecond

// formatProviderLabel produces a clean display prefix for a provider slug
// (e.g. "mygateway" -> "Mygateway", "my-gateway" -> "My-Gateway") without
// using deprecated strings.Title.
func formatProviderLabel(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(name))
	capNext := true
	for _, r := range name {
		if r == '-' || r == '_' || unicode.IsSpace(r) {
			b.WriteRune(r)
			capNext = true
			continue
		}
		if capNext {
			b.WriteRune(unicode.ToUpper(r))
			capNext = false
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type bodyReadCounter struct {
	r         io.Reader
	bytesRead int64
}

func (c *bodyReadCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.bytesRead += int64(n)
	return n, err
}

func streamCloseSide(ctx context.Context) string {
	if ctx != nil && ctx.Err() != nil {
		return fmt.Sprintf("client context closed (%v)", ctx.Err())
	}
	return "peer/upstream closed before stream terminator"
}

type discoveredModelPricing struct {
	capacityBilled bool
	reason         string
	billing        string
}

type OpenAIProvider struct {
	providerName    string
	baseURL         string
	modelsURL       string
	apiKeyFn        func() string
	isLocal         bool
	httpClient      *http.Client
	discoverTimeout time.Duration

	pricingMu         sync.RWMutex
	discoveredPricing map[string]discoveredModelPricing
	discoveredOnce    bool
}

// SetModelsURL overrides the default <baseURL>/models endpoint used by DiscoverModels.
func (p *OpenAIProvider) SetModelsURL(rawURL string) {
	p.modelsURL = strings.TrimSpace(rawURL)
}

func NewOpenAIProvider(providerName, baseURL string, apiKeyFn func() string, isLocal bool) *OpenAIProvider {
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}
	return &OpenAIProvider{
		providerName: providerName,
		baseURL:      strings.TrimRight(baseURL, "/"),
		apiKeyFn:     apiKeyFn,
		isLocal:      isLocal,
		httpClient: &http.Client{
			Timeout: 10 * time.Minute,
		},
		discoverTimeout: defaultDiscoverTimeout,
	}
}

func (p *OpenAIProvider) ContextWindow(model string) int {
	return LookupModel(model).ContextWindow
}

// DiscoverModels queries GET <modelsURL> (or <baseURL>/models) supporting OpenAI-compatible
// {"data":[...]} and gateway catalog {"items":[...]} / {"models":[...]} schemas.
func (p *OpenAIProvider) DiscoverModels(ctx context.Context) ([]ModelSpec, error) {
	timeout := p.discoverTimeout
	if timeout <= 0 {
		timeout = defaultDiscoverTimeout
	}
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoint := p.modelsURL
	if endpoint == "" {
		endpoint = p.baseURL + "/models"
	}
	req, err := http.NewRequestWithContext(dCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if p.apiKeyFn != nil {
		if key := strings.TrimSpace(p.apiKeyFn()); key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	type discoveredAccessEntry struct {
		CostTracked      *bool  `json:"costTracked"`
		CostTrackedSnake *bool  `json:"cost_tracked"`
		Billing          string `json:"billing"`
	}
	type discoveredItem struct {
		ID               string                  `json:"id"`
		ContextWindow    int                     `json:"context_window"`
		ContextLength    int                     `json:"context_length"`
		MaxModelLen      int                     `json:"max_model_len"`
		MaxContextLength int                     `json:"max_context_length"`
		MaxInputTokens   int                     `json:"max_input_tokens"`
		CostTracked      *bool                   `json:"costTracked"`
		CostTrackedSnake *bool                   `json:"cost_tracked"`
		Billing          string                  `json:"billing"`
		Access           []discoveredAccessEntry `json:"access"`
		APIs             []struct {
			Access []discoveredAccessEntry `json:"access"`
		} `json:"apis"`
		Status *struct {
			Value string `json:"value"`
		} `json:"status"`
	}
	var parsed struct {
		Data   []discoveredItem `json:"data"`
		Items  []discoveredItem `json:"items"`
		Models []discoveredItem `json:"models"`
	}
	cr := &bodyReadCounter{r: io.LimitReader(resp.Body, 8<<20)}
	if err := json.NewDecoder(cr).Decode(&parsed); err != nil {
		return nil, fmt.Errorf(
			"%s models decode error (status=%d content_length=%d transfer_encoding=%v bytes_read=%d close_side=%s): %w",
			p.providerName, resp.StatusCode, resp.ContentLength, resp.TransferEncoding,
			cr.bytesRead, streamCloseSide(dCtx), err,
		)
	}
	items := parsed.Data
	if len(items) == 0 {
		items = parsed.Items
	}
	if len(items) == 0 {
		items = parsed.Models
	}

	classifyPricing := func(item discoveredItem) discoveredModelPricing {
		topBilling := strings.ToLower(strings.TrimSpace(item.Billing))
		if topBilling == "capacity" {
			return discoveredModelPricing{capacityBilled: true, reason: "capacity", billing: "capacity"}
		}
		topTracked := item.CostTracked
		if topTracked == nil {
			topTracked = item.CostTrackedSnake
		}
		if topTracked != nil {
			if !*topTracked {
				return discoveredModelPricing{capacityBilled: true, reason: "cost_tracked=false", billing: topBilling}
			}
			return discoveredModelPricing{capacityBilled: false, billing: topBilling}
		}

		var allAccess []discoveredAccessEntry
		allAccess = append(allAccess, item.Access...)
		for _, apiEntry := range item.APIs {
			allAccess = append(allAccess, apiEntry.Access...)
		}
		if len(allAccess) == 0 {
			return discoveredModelPricing{billing: topBilling}
		}

		sawTrackedFlag := false
		anyTrackedTrue := false
		anyCapacity := false
		for _, acc := range allAccess {
			ab := strings.ToLower(strings.TrimSpace(acc.Billing))
			if ab == "capacity" {
				anyCapacity = true
			}
			ct := acc.CostTracked
			if ct == nil {
				ct = acc.CostTrackedSnake
			}
			if ct != nil {
				sawTrackedFlag = true
				if *ct {
					anyTrackedTrue = true
				}
			}
		}
		if sawTrackedFlag && !anyTrackedTrue {
			reason := "cost_tracked=false"
			billing := topBilling
			if anyCapacity {
				reason = "capacity"
				if billing == "" {
					billing = "capacity"
				}
			}
			return discoveredModelPricing{capacityBilled: true, reason: reason, billing: billing}
		}
		if anyCapacity && !anyTrackedTrue {
			return discoveredModelPricing{capacityBilled: true, reason: "capacity", billing: "capacity"}
		}
		return discoveredModelPricing{billing: topBilling}
	}

	provLabel := formatProviderLabel(p.providerName)
	seen := make(map[string]bool, len(items))
	pricingMap := make(map[string]discoveredModelPricing, len(items)*2)
	var specs []ModelSpec
	for _, item := range items {
		rawID := strings.TrimSpace(item.ID)
		if rawID == "" {
			continue
		}
		// Preserve any slashes in rawID (e.g. "anthropic/claude-sonnet-4-6" -> "<provider>/anthropic/claude-sonnet-4-6")
		// so SplitProviderModel strips only the first "/" and keeps the verbatim gateway model ID on the wire.
		fullID := p.providerName + "/" + rawID
		key := strings.ToLower(fullID)
		if seen[key] {
			continue
		}
		seen[key] = true

		pricing := classifyPricing(item)
		pricingMap[strings.ToLower(rawID)] = pricing
		pricingMap[key] = pricing

		win := item.ContextWindow
		if win <= 0 {
			win = item.ContextLength
		}
		if win <= 0 {
			win = item.MaxModelLen
		}
		if win <= 0 {
			win = item.MaxContextLength
		}
		if win <= 0 {
			win = item.MaxInputTokens
		}
		if win <= 0 {
			win = 262_144
		}
		lbl := rawID
		if provLabel != "" {
			lbl = provLabel + " · " + rawID
		}
		if item.Status != nil && item.Status.Value == "loaded" {
			lbl += " ●"
		}
		efforts := []string{"minimal", "high"}
		if !p.isLocal {
			efforts = []string{"low", "medium", "high"}
		}
		_, knownPrice := estimateOpenAICost(rawID, 0, 0, 0)
		specs = append(specs, ModelSpec{
			ID:               fullID,
			Provider:         p.providerName,
			Label:            lbl,
			ContextWindow:    win,
			DefaultMaxOutput: 16_384,
			Efforts:          efforts,
			DefaultEffort:    "high",
			Available:        true,
			Billing:          pricing.billing,
			CapacityBilled:   pricing.capacityBilled,
			CostUntracked:    !pricing.capacityBilled && !p.isLocal && !knownPrice,
		})
	}
	p.pricingMu.Lock()
	p.discoveredPricing = pricingMap
	p.discoveredOnce = true
	p.pricingMu.Unlock()
	// Put loaded models first for instant zero-swap latency, then sort cleanly by ID.
	sort.SliceStable(specs, func(i, j int) bool {
		li := strings.HasSuffix(specs[i].Label, "●")
		lj := strings.HasSuffix(specs[j].Label, "●")
		if li != lj {
			return li
		}
		liID := strings.ToLower(specs[i].ID)
		ljID := strings.ToLower(specs[j].ID)
		if liID != ljID {
			return liID < ljID
		}
		return specs[i].ID < specs[j].ID
	})
	return specs, nil
}

type oaiToolCallWire struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type oaiMessageWire struct {
	Role       string            `json:"role"`
	Content    any               `json:"content,omitempty"`
	ToolCalls  []oaiToolCallWire `json:"tool_calls,omitempty"`
	ToolCallID string            `json:"tool_call_id,omitempty"`
}

func (p *OpenAIProvider) GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error) {
	apiKey := ""
	if p.apiKeyFn != nil {
		apiKey = strings.TrimSpace(p.apiKeyFn())
	}
	if !p.isLocal && apiKey == "" {
		return GenerateResult{}, fmt.Errorf("%s API key is not set (configure in Web UI Settings -> Provider Keys or ~/.config/yoke/env)", strings.ToUpper(p.providerName))
	}

	if req.TimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutSec)*time.Second)
		defer cancel()
	}

	_, wireModel := SplitProviderModel(req.Model)
	if wireModel == "" {
		wireModel = req.Model
	}
	isRealOpenAI := !p.isLocal && (p.providerName == "openai" || strings.Contains(strings.ToLower(p.baseURL), "api.openai.com"))
	if isRealOpenAI && useOpenAIResponsesAPI(wireModel) {
		return p.generateResponsesStream(ctx, apiKey, wireModel, req, cb)
	}
	isReasoning := isOpenAIReasoningModel(wireModel)

	var msgs []oaiMessageWire
	if strings.TrimSpace(req.SystemPrompt) != "" {
		sysRole := "system"
		if isRealOpenAI && isReasoning {
			sysRole = "developer"
		}
		msgs = append(msgs, oaiMessageWire{Role: sysRole, Content: req.SystemPrompt})
	}

	for _, m := range req.Messages {
		if m.Role == "model" {
			var txt strings.Builder
			var tcs []oaiToolCallWire
			for _, part := range m.Parts {
				if part.FunctionCall != nil {
					callID := normalizeOAICallID(part.FunctionCall.ID)
					argsStr := string(part.FunctionCall.Args)
					if strings.TrimSpace(argsStr) == "" {
						argsStr = "{}"
					}
					tc := oaiToolCallWire{ID: callID, Type: "function"}
					tc.Function.Name = part.FunctionCall.Name
					tc.Function.Arguments = argsStr
					tcs = append(tcs, tc)
				} else if !part.Thought && part.Text != "" {
					txt.WriteString(part.Text)
				}
			}
			am := oaiMessageWire{Role: "assistant"}
			if txt.Len() > 0 || len(tcs) == 0 {
				am.Content = txt.String()
			}
			if len(tcs) > 0 {
				am.ToolCalls = tcs
			}
			msgs = append(msgs, am)
			continue
		}

		// User or compaction_summary or FunctionResponse
		prefix := ""
		if m.Role == "compaction_summary" {
			prefix = "[CONVERSATION COMPACTION SUMMARY]\n"
		}
		var userContentParts []map[string]any
		var plainTexts []string
		hasImages := false

		for _, part := range m.Parts {
			if part.FunctionResponse != nil {
				outBytes, _ := json.Marshal(part.FunctionResponse.Response)
				rawID := part.FunctionResponse.ID
				if rawID == "" {
					rawID = part.FunctionResponse.Name
				}
				callID := normalizeOAICallID(rawID)
				msgs = append(msgs, oaiMessageWire{
					Role:       "tool",
					ToolCallID: callID,
					Content:    string(outBytes),
				})
				continue
			}
			if part.BlobRef != nil && req.BlobResolver != nil {
				mime, raw, err := req.BlobResolver(part.BlobRef.SHA256)
				if err == nil && len(raw) > 0 {
					if mime == "" {
						mime = "image/png"
					}
					hasImages = true
					userContentParts = append(userContentParts, map[string]any{
						"type": "image_url",
						"image_url": map[string]string{
							"url": fmt.Sprintf("data:%s;base64,%s", mime, base64.StdEncoding.EncodeToString(raw)),
						},
					})
				}
				continue
			}
			if part.Text != "" {
				t := prefix + part.Text
				prefix = ""
				plainTexts = append(plainTexts, t)
				userContentParts = append(userContentParts, map[string]any{"type": "text", "text": t})
			}
		}

		if hasImages {
			msgs = append(msgs, oaiMessageWire{Role: "user", Content: userContentParts})
		} else if len(plainTexts) > 0 {
			joined := strings.Join(plainTexts, "\n")
			if n := len(msgs); n > 0 && msgs[n-1].Role == "user" {
				if prevStr, ok := msgs[n-1].Content.(string); ok {
					msgs[n-1].Content = prevStr + "\n\n" + joined
					continue
				}
			}
			msgs = append(msgs, oaiMessageWire{Role: "user", Content: joined})
		}
	}

	anyRequestImage := false
	for _, m := range msgs {
		if parts, ok := m.Content.([]map[string]any); ok {
			for _, pt := range parts {
				if pt["type"] == "image_url" {
					anyRequestImage = true
					break
				}
			}
		}
		if anyRequestImage {
			break
		}
	}

	// Vision guard: text-only `qwen3-coder` has no vision tower and returns HTTP 400 on image_url.
	// Auto-route image turns to vision-capable `qwen3-moe` so transcripts are never poisoned.
	if p.isLocal && anyRequestImage && strings.Contains(strings.ToLower(wireModel), "coder") {
		wireModel = "qwen3-moe"
	}

	payload := map[string]any{
		"model":          wireModel,
		"messages":       msgs,
		"stream":         true,
		"stream_options": map[string]bool{"include_usage": true},
	}

	maxOut := req.MaxOutputTokens
	if p.isLocal {
		if maxOut <= 0 || maxOut > 16_384 {
			maxOut = 16_384
		}
		eff := strings.ToLower(strings.TrimSpace(req.Effort))
		enableThink := eff != "off" && eff != "minimal" && eff != "none"
		lowM := strings.ToLower(wireModel)
		ctKwargs := map[string]any{"enable_thinking": enableThink}
		if strings.HasPrefix(lowM, "qwen3") && !strings.Contains(lowM, "coder") {
			payload["top_k"] = 20
			if !enableThink {
				payload["temperature"] = 0.55
				payload["top_p"] = 0.85
				payload["presence_penalty"] = 0.1
			} else {
				payload["temperature"] = 0.6
				payload["top_p"] = 0.95
				if strings.Contains(lowM, "3.8") {
					normEff := "medium"
					switch eff {
					case "low":
						normEff = "low"
					case "high", "xhigh", "max":
						normEff = "xhigh"
					}
					ctKwargs["reasoning_effort"] = normEff
					payload["presence_penalty"] = 0.25
				} else {
					payload["presence_penalty"] = 0.1
				}
			}
		}
		payload["chat_template_kwargs"] = ctKwargs
		payload["max_tokens"] = maxOut
	} else {
		if maxOut > 32_768 {
			maxOut = 32_768
		}
		if isReasoning {
			lowM := strings.ToLower(wireModel)
			eff := strings.ToLower(strings.TrimSpace(req.Effort))
			if eff == "" {
				eff = "high"
			}
			supportsXHigh := strings.HasPrefix(lowM, "gpt-5.2") || strings.HasPrefix(lowM, "gpt-5.4") || strings.HasPrefix(lowM, "codex")
			supportsMinimal := strings.HasPrefix(lowM, "gpt-5")
			if eff == "xhigh" && !supportsXHigh {
				eff = "high"
			}
			if eff == "minimal" && !supportsMinimal {
				eff = "low"
			}
			payload["reasoning_effort"] = eff
		}
		if maxOut > 0 {
			if isRealOpenAI {
				// Real OpenAI API requires `max_completion_tokens` (o1/o3/o4/gpt-5 reject `max_tokens` with HTTP 400!)
				payload["max_completion_tokens"] = maxOut
			} else {
				payload["max_tokens"] = maxOut
			}
		}
	}

	if len(req.Tools) > 0 && len(req.OutputSchema) == 0 {
		var toolsWire []map[string]any
		for _, ts := range req.Tools {
			toolsWire = append(toolsWire, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        ts.Name,
					"description": ts.Description,
					"parameters":  ts.Parameters,
				},
			})
		}
		payload["tools"] = toolsWire
	}
	if len(req.OutputSchema) > 0 {
		payload["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "output",
				"schema": req.OutputSchema,
			},
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return GenerateResult{}, err
	}

	var resp *http.Response
	for attempt := 0; attempt < 3; attempt++ {
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(bodyBytes))
		if reqErr != nil {
			return GenerateResult{}, reqErr
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "text/event-stream")
		if apiKey != "" {
			httpReq.Header.Set("Authorization", "Bearer "+apiKey)
		}
		r, doErr := p.httpClient.Do(httpReq)
		if doErr != nil {
			if attempt < 2 && ctx.Err() == nil {
				time.Sleep(time.Duration(400*(attempt+1)) * time.Millisecond)
				continue
			}
			return GenerateResult{}, fmt.Errorf("%s connection error (%s): %w", p.providerName, p.baseURL, doErr)
		}
		if (r.StatusCode == http.StatusTooManyRequests || r.StatusCode >= 500) && attempt < 2 {
			_ = r.Body.Close()
			time.Sleep(time.Duration(600*(attempt+1)) * time.Millisecond)
			continue
		}
		resp = r
		break
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return GenerateResult{}, fmt.Errorf("%s HTTP %d: %s", p.providerName, resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	type partialTool struct {
		id   string
		name string
		args strings.Builder
	}
	toolMap := make(map[int]*partialTool)
	var thoughtBuf strings.Builder
	var textBuf strings.Builder
	var inTok, cachedTok, outTok int

	cr := &bodyReadCounter{r: resp.Body}
	sc := bufio.NewScanner(cr)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var sseLines, sseFrames int
	var sawDone bool

	for sc.Scan() {
		sseLines++
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		dataStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if dataStr == "" {
			continue
		}
		if dataStr == "[DONE]" {
			sawDone = true
			continue
		}
		sseFrames++

		var chunk struct {
			Choices []struct {
				Delta struct {
					Content          string `json:"content"`
					Reasoning        string `json:"reasoning"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens        int `json:"prompt_tokens"`
				CompletionTokens    int `json:"completion_tokens"`
				PromptTokensDetails *struct {
					CachedTokens int `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		if json.Unmarshal([]byte(dataStr), &chunk) != nil {
			continue
		}
		if chunk.Usage != nil {
			inTok = chunk.Usage.PromptTokens
			outTok = chunk.Usage.CompletionTokens
			if chunk.Usage.PromptTokensDetails != nil {
				cachedTok = chunk.Usage.PromptTokensDetails.CachedTokens
			}
		}
		for _, ch := range chunk.Choices {
			rDelta := ch.Delta.Reasoning
			if rDelta == "" {
				rDelta = ch.Delta.ReasoningContent
			}
			if rDelta != "" {
				thoughtBuf.WriteString(rDelta)
				if cb.OnThoughtDelta != nil {
					cb.OnThoughtDelta(rDelta)
				}
			}
			if ch.Delta.Content != "" {
				textBuf.WriteString(ch.Delta.Content)
				if cb.OnTextDelta != nil {
					cb.OnTextDelta(ch.Delta.Content)
				}
			}
			for _, tc := range ch.Delta.ToolCalls {
				pt, ok := toolMap[tc.Index]
				if !ok {
					pt = &partialTool{}
					toolMap[tc.Index] = pt
				}
				if tc.ID != "" {
					pt.id = tc.ID
				}
				if tc.Function.Name != "" {
					pt.name += tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					pt.args.WriteString(tc.Function.Arguments)
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return GenerateResult{}, fmt.Errorf(
			"%s stream read error (status=%d content_length=%d transfer_encoding=%v bytes_read=%d sse_lines=%d sse_frames=%d saw_done=%v close_side=%s): %w",
			p.providerName, resp.StatusCode, resp.ContentLength, resp.TransferEncoding,
			cr.bytesRead, sseLines, sseFrames, sawDone, streamCloseSide(ctx), err,
		)
	}

	var parts []store.MessagePart
	if thoughtBuf.Len() > 0 {
		parts = append(parts, store.MessagePart{Thought: true, Text: thoughtBuf.String()})
	}
	if textBuf.Len() > 0 {
		parts = append(parts, store.MessagePart{Text: textBuf.String()})
	}
	if len(toolMap) > 0 {
		indices := make([]int, 0, len(toolMap))
		for idx := range toolMap {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		for _, idx := range indices {
			pt := toolMap[idx]
			cid := pt.id
			if cid == "" {
				cid = "call_" + uuid.NewString()[:8]
			}
			rawArgs := strings.TrimSpace(pt.args.String())
			if rawArgs == "" {
				rawArgs = "{}"
			}
			parts = append(parts, store.MessagePart{
				FunctionCall: &store.FunctionCall{
					ID:   cid,
					Name: pt.name,
					Args: json.RawMessage(rawArgs),
				},
			})
		}
	}

	cost, pricingKind, reason := p.computeCost(ctx, wireModel, req.Model, inTok, cachedTok, outTok)
	return GenerateResult{
		Parts:               parts,
		InputTokens:         inTok,
		CachedTokens:        cachedTok,
		OutputTokens:        outTok,
		CostUSD:             cost,
		PricingKind:         pricingKind,
		CostUntracked:       pricingKind == PricingUntracked,
		CostUntrackedReason: reason,
	}, nil
}

// ClassifyModelPricing classifies model as PricingTracked, PricingCapacityBilled, or PricingUntracked,
// lazily querying models_url if configured and not yet discovered.
func (p *OpenAIProvider) ClassifyModelPricing(ctx context.Context, model string) (PricingKind, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	_, wireModel := SplitProviderModel(model)
	if wireModel == "" {
		wireModel = strings.TrimSpace(model)
	}
	if meta, ok := p.lookupDiscoveredPricing(ctx, wireModel, model); ok && meta.capacityBilled {
		return PricingCapacityBilled, meta.reason
	}
	if p.isLocal {
		return PricingTracked, ""
	}
	if _, known := estimateOpenAICost(wireModel, 0, 0, 0); known {
		return PricingTracked, ""
	}
	return PricingUntracked, "unknown_model"
}

func (p *OpenAIProvider) lookupDiscoveredPricing(ctx context.Context, wireModel, fullModel string) (discoveredModelPricing, bool) {
	p.pricingMu.RLock()
	discovered := p.discoveredOnce
	var meta discoveredModelPricing
	var found bool
	if p.discoveredPricing != nil {
		if m, ok := p.discoveredPricing[strings.ToLower(strings.TrimSpace(wireModel))]; ok {
			meta, found = m, true
		} else if m, ok := p.discoveredPricing[strings.ToLower(strings.TrimSpace(fullModel))]; ok {
			meta, found = m, true
		}
	}
	p.pricingMu.RUnlock()
	if found || discovered || p.modelsURL == "" {
		return meta, found
	}
	// Lazily populate pricing metadata from models_url if GenerateStream/Classify ran before DiscoverModels.
	if _, err := p.DiscoverModels(ctx); err != nil {
		p.pricingMu.Lock()
		p.discoveredOnce = true
		p.pricingMu.Unlock()
		return discoveredModelPricing{}, false
	}
	p.pricingMu.RLock()
	defer p.pricingMu.RUnlock()
	if m, ok := p.discoveredPricing[strings.ToLower(strings.TrimSpace(wireModel))]; ok {
		return m, true
	}
	if m, ok := p.discoveredPricing[strings.ToLower(strings.TrimSpace(fullModel))]; ok {
		return m, true
	}
	return discoveredModelPricing{}, false
}

func (p *OpenAIProvider) computeCost(ctx context.Context, wireModel, fullModel string, inTok, cachedTok, outTok int) (cost float64, kind PricingKind, reason string) {
	if meta, ok := p.lookupDiscoveredPricing(ctx, wireModel, fullModel); ok && meta.capacityBilled {
		return 0.0, PricingCapacityBilled, meta.reason
	}
	if p.isLocal {
		return 0.0, PricingTracked, ""
	}
	est, known := estimateOpenAICost(wireModel, inTok, cachedTok, outTok)
	if !known {
		return 0.0, PricingUntracked, "unknown_model"
	}
	return est, PricingTracked, ""
}

// generateResponsesStream executes OpenAI's /v1/responses SSE protocol for GPT-6.2 Astra/Sol, Codex, and Pro reasoning models,
// streaming live reasoning summary deltas, output text, and stateless multi-turn function calls.
func (p *OpenAIProvider) generateResponsesStream(ctx context.Context, apiKey, wireModel string, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error) {
	var input []map[string]any

	for _, m := range req.Messages {
		if m.Role == "model" {
			var txt strings.Builder
			for _, part := range m.Parts {
				if !part.Thought && part.FunctionCall == nil && part.Text != "" {
					txt.WriteString(part.Text)
				}
			}
			if txt.Len() > 0 {
				input = append(input, map[string]any{
					"role":    "assistant",
					"content": txt.String(),
				})
			}
			for _, part := range m.Parts {
				if part.FunctionCall != nil {
					callID := normalizeOAICallID(part.FunctionCall.ID)
					argsStr := strings.TrimSpace(string(part.FunctionCall.Args))
					if argsStr == "" {
						argsStr = "{}"
					}
					input = append(input, map[string]any{
						"type":      "function_call",
						"call_id":   callID,
						"name":      part.FunctionCall.Name,
						"arguments": argsStr,
					})
				}
			}
			continue
		}

		prefix := ""
		if m.Role == "compaction_summary" {
			prefix = "[CONVERSATION COMPACTION SUMMARY]\n"
		}
		var userParts []map[string]any
		var plainTexts []string
		hasImages := false

		for _, part := range m.Parts {
			if part.FunctionResponse != nil {
				outBytes, _ := json.Marshal(part.FunctionResponse.Response)
				rawID := part.FunctionResponse.ID
				if rawID == "" {
					rawID = part.FunctionResponse.Name
				}
				callID := normalizeOAICallID(rawID)
				input = append(input, map[string]any{
					"type":    "function_call_output",
					"call_id": callID,
					"output":  string(outBytes),
				})
				continue
			}
			if part.BlobRef != nil && req.BlobResolver != nil {
				mime, raw, err := req.BlobResolver(part.BlobRef.SHA256)
				if err == nil && len(raw) > 0 {
					if mime == "" {
						mime = "image/png"
					}
					hasImages = true
					userParts = append(userParts, map[string]any{
						"type":      "input_image",
						"image_url": fmt.Sprintf("data:%s;base64,%s", mime, base64.StdEncoding.EncodeToString(raw)),
					})
				}
				continue
			}
			if part.Text != "" {
				t := prefix + part.Text
				prefix = ""
				plainTexts = append(plainTexts, t)
				userParts = append(userParts, map[string]any{"type": "input_text", "text": t})
			}
		}

		if hasImages {
			input = append(input, map[string]any{"role": "user", "content": userParts})
		} else if len(plainTexts) > 0 {
			joined := strings.Join(plainTexts, "\n")
			if n := len(input); n > 0 && input[n-1]["role"] == "user" {
				if prevStr, ok := input[n-1]["content"].(string); ok {
					input[n-1]["content"] = prevStr + "\n\n" + joined
					continue
				}
			}
			input = append(input, map[string]any{"role": "user", "content": joined})
		}
	}

	payload := map[string]any{
		"model":  wireModel,
		"input":  input,
		"stream": true,
	}
	if strings.TrimSpace(req.SystemPrompt) != "" {
		payload["instructions"] = req.SystemPrompt
	}

	maxOut := req.MaxOutputTokens
	if maxOut > 128_000 {
		maxOut = 128_000
	}
	if maxOut > 0 {
		payload["max_output_tokens"] = maxOut
	}

	if isOpenAIReasoningModel(wireModel) {
		eff := strings.ToLower(strings.TrimSpace(req.Effort))
		if eff == "" {
			eff = "high"
		}
		if eff == "minimal" || eff == "none" {
			eff = "low"
		}
		payload["reasoning"] = map[string]any{
			"effort":  eff,
			"summary": "auto",
		}
	}

	if len(req.Tools) > 0 && len(req.OutputSchema) == 0 {
		var toolsWire []map[string]any
		for _, ts := range req.Tools {
			toolsWire = append(toolsWire, map[string]any{
				"type":        "function",
				"name":        ts.Name,
				"description": ts.Description,
				"parameters":  ts.Parameters,
			})
		}
		payload["tools"] = toolsWire
	}
	if len(req.OutputSchema) > 0 {
		payload["text"] = map[string]any{
			"format": map[string]any{
				"type":   "json_schema",
				"name":   "output",
				"schema": req.OutputSchema,
				"strict": false,
			},
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return GenerateResult{}, err
	}

	var resp *http.Response
	for attempt := 0; attempt < 3; attempt++ {
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/responses", bytes.NewReader(bodyBytes))
		if reqErr != nil {
			return GenerateResult{}, reqErr
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "text/event-stream")
		if apiKey != "" {
			httpReq.Header.Set("Authorization", "Bearer "+apiKey)
		}
		r, doErr := p.httpClient.Do(httpReq)
		if doErr != nil {
			if attempt < 2 && ctx.Err() == nil {
				time.Sleep(time.Duration(400*(attempt+1)) * time.Millisecond)
				continue
			}
			return GenerateResult{}, fmt.Errorf("%s connection error (%s): %w", p.providerName, p.baseURL, doErr)
		}
		if (r.StatusCode == http.StatusTooManyRequests || r.StatusCode >= 500) && attempt < 2 {
			_ = r.Body.Close()
			time.Sleep(time.Duration(600*(attempt+1)) * time.Millisecond)
			continue
		}
		resp = r
		break
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return GenerateResult{}, fmt.Errorf("%s HTTP %d: %s", p.providerName, resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var thoughtBuf strings.Builder
	var textBuf strings.Builder
	var funcCalls []store.FunctionCall
	var inTok, cachedTok, outTok int

	cr := &bodyReadCounter{r: resp.Body}
	sc := bufio.NewScanner(cr)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var sseLines, sseFrames int
	var sawDone bool

	for sc.Scan() {
		sseLines++
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		dataStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if dataStr == "" {
			continue
		}
		if dataStr == "[DONE]" {
			sawDone = true
			continue
		}
		sseFrames++

		var ev struct {
			Type  string `json:"type"`
			Delta string `json:"delta"`
			Item  *struct {
				ID        string `json:"id"`
				Type      string `json:"type"`
				CallID    string `json:"call_id"`
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			} `json:"item"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
			Response *struct {
				Error *struct {
					Message string `json:"message"`
				} `json:"error"`
				Usage *struct {
					InputTokens        int `json:"input_tokens"`
					OutputTokens       int `json:"output_tokens"`
					InputTokensDetails *struct {
						CachedTokens int `json:"cached_tokens"`
					} `json:"input_tokens_details"`
				} `json:"usage"`
			} `json:"response"`
		}
		if json.Unmarshal([]byte(dataStr), &ev) != nil {
			continue
		}

		switch ev.Type {
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
			if ev.Delta != "" {
				thoughtBuf.WriteString(ev.Delta)
				if cb.OnThoughtDelta != nil {
					cb.OnThoughtDelta(ev.Delta)
				}
			}
		case "response.reasoning_summary_part.done":
			if thoughtBuf.Len() > 0 && !strings.HasSuffix(thoughtBuf.String(), "\n") {
				thoughtBuf.WriteString("\n")
				if cb.OnThoughtDelta != nil {
					cb.OnThoughtDelta("\n")
				}
			}
		case "response.output_text.delta":
			if ev.Delta != "" {
				textBuf.WriteString(ev.Delta)
				if cb.OnTextDelta != nil {
					cb.OnTextDelta(ev.Delta)
				}
			}
		case "response.output_item.done":
			if ev.Item != nil && ev.Item.Type == "function_call" {
				cid := ev.Item.CallID
				if cid == "" {
					cid = ev.Item.ID
				}
				cid = normalizeOAICallID(cid)
				rawArgs := strings.TrimSpace(ev.Item.Arguments)
				if rawArgs == "" {
					rawArgs = "{}"
				}
				funcCalls = append(funcCalls, store.FunctionCall{
					ID:   cid,
					Name: ev.Item.Name,
					Args: json.RawMessage(rawArgs),
				})
			}
		case "response.completed":
			if ev.Response != nil && ev.Response.Usage != nil {
				inTok = ev.Response.Usage.InputTokens
				outTok = ev.Response.Usage.OutputTokens
				if ev.Response.Usage.InputTokensDetails != nil {
					cachedTok = ev.Response.Usage.InputTokensDetails.CachedTokens
				}
			}
		case "response.failed", "error":
			msg := "stream failed"
			if ev.Error != nil && ev.Error.Message != "" {
				msg = ev.Error.Message
			} else if ev.Response != nil && ev.Response.Error != nil && ev.Response.Error.Message != "" {
				msg = ev.Response.Error.Message
			}
			return GenerateResult{}, fmt.Errorf("%s error: %s", p.providerName, msg)
		}
	}
	if err := sc.Err(); err != nil {
		return GenerateResult{}, fmt.Errorf(
			"%s stream read error (status=%d content_length=%d transfer_encoding=%v bytes_read=%d sse_lines=%d sse_frames=%d saw_done=%v close_side=%s): %w",
			p.providerName, resp.StatusCode, resp.ContentLength, resp.TransferEncoding,
			cr.bytesRead, sseLines, sseFrames, sawDone, streamCloseSide(ctx), err,
		)
	}

	var parts []store.MessagePart
	if thoughtBuf.Len() > 0 {
		parts = append(parts, store.MessagePart{Thought: true, Text: strings.TrimSpace(thoughtBuf.String())})
	}
	if textBuf.Len() > 0 {
		parts = append(parts, store.MessagePart{Text: textBuf.String()})
	}
	for i := range funcCalls {
		fc := funcCalls[i]
		parts = append(parts, store.MessagePart{FunctionCall: &fc})
	}

	cost, pricingKind, reason := p.computeCost(ctx, wireModel, req.Model, inTok, cachedTok, outTok)
	return GenerateResult{
		Parts:               parts,
		InputTokens:         inTok,
		CachedTokens:        cachedTok,
		OutputTokens:        outTok,
		CostUSD:             cost,
		PricingKind:         pricingKind,
		CostUntracked:       pricingKind == PricingUntracked,
		CostUntrackedReason: reason,
	}, nil
}
