package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/store"
)

type AnthropicProvider struct {
	baseURL    string
	apiKeyFn   func() string
	httpClient *http.Client
}

func NewAnthropicProvider(baseURL string, apiKeyFn func() string) *AnthropicProvider {
	if baseURL == "" {
		baseURL = "https://api.anthropic.com"
	}
	return &AnthropicProvider{
		baseURL:  strings.TrimRight(baseURL, "/"),
		apiKeyFn: apiKeyFn,
		httpClient: &http.Client{
			Timeout: 10 * time.Minute,
		},
	}
}

func (a *AnthropicProvider) ContextWindow(model string) int {
	return LookupModel(model).ContextWindow
}

func (a *AnthropicProvider) GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error) {
	apiKey := ""
	if a.apiKeyFn != nil {
		apiKey = strings.TrimSpace(a.apiKeyFn())
	}
	if apiKey == "" {
		return GenerateResult{}, fmt.Errorf("ANTHROPIC_API_KEY is not set (configure in Web UI Settings -> Provider Keys or ~/.config/tawl/env)")
	}

	if req.TimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutSec)*time.Second)
		defer cancel()
	}

	wireModel, payload := buildAnthropicPayload(req)

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return GenerateResult{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/v1/messages", bytes.NewReader(bodyBytes))
	if err != nil {
		return GenerateResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", apiKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")

	resp, err := a.httpClient.Do(httpReq)
	if err != nil {
		return GenerateResult{}, fmt.Errorf("anthropic http error: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return GenerateResult{}, fmt.Errorf("anthropic HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	type blockAcc struct {
		btype     string
		id        string
		name      string
		text      strings.Builder
		signature string
	}
	blocks := make(map[int]*blockAcc)
	var inTok, cacheWriteTok, cachedTok, outTok int

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var ev struct {
			Type    string `json:"type"`
			Index   int    `json:"index"`
			Message *struct {
				Usage struct {
					InputTokens              int `json:"input_tokens"`
					CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
					CacheReadInputTokens     int `json:"cache_read_input_tokens"`
					OutputTokens             int `json:"output_tokens"`
				} `json:"usage"`
			} `json:"message"`
			ContentBlock *struct {
				Type string `json:"type"`
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"content_block"`
			Delta *struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				Signature   string `json:"signature"`
				PartialJSON string `json:"partial_json"`
			} `json:"delta"`
			Usage *struct {
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal([]byte(raw), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				cacheWriteTok = ev.Message.Usage.CacheCreationInputTokens
				cachedTok = ev.Message.Usage.CacheReadInputTokens
				inTok = ev.Message.Usage.InputTokens + cacheWriteTok + cachedTok
				outTok = ev.Message.Usage.OutputTokens
			}
		case "content_block_start":
			if ev.ContentBlock != nil {
				blocks[ev.Index] = &blockAcc{
					btype: ev.ContentBlock.Type,
					id:    ev.ContentBlock.ID,
					name:  ev.ContentBlock.Name,
				}
			}
		case "content_block_delta":
			b := blocks[ev.Index]
			if b == nil || ev.Delta == nil {
				continue
			}
			switch ev.Delta.Type {
			case "thinking_delta":
				b.text.WriteString(ev.Delta.Thinking)
				if cb.OnThoughtDelta != nil {
					cb.OnThoughtDelta(ev.Delta.Thinking)
				}
			case "signature_delta":
				b.signature += ev.Delta.Signature
			case "text_delta":
				b.text.WriteString(ev.Delta.Text)
				if cb.OnTextDelta != nil {
					cb.OnTextDelta(ev.Delta.Text)
				}
			case "input_json_delta":
				b.text.WriteString(ev.Delta.PartialJSON)
			}
		case "message_delta":
			if ev.Usage != nil && ev.Usage.OutputTokens > 0 {
				outTok = ev.Usage.OutputTokens
			}
		}
	}

	indices := make([]int, 0, len(blocks))
	for i := range blocks {
		indices = append(indices, i)
	}
	sort.Ints(indices)

	var parts []store.MessagePart
	for _, idx := range indices {
		b := blocks[idx]
		switch b.btype {
		case "thinking":
			parts = append(parts, store.MessagePart{Thought: true, Text: b.text.String(), ThoughtSignature: b.signature})
		case "text":
			if b.text.Len() > 0 {
				parts = append(parts, store.MessagePart{Text: b.text.String()})
			}
		case "tool_use":
			argsStr := strings.TrimSpace(b.text.String())
			if argsStr == "" {
				argsStr = "{}"
			}
			parts = append(parts, store.MessagePart{
				FunctionCall: &store.FunctionCall{
					ID:   b.id,
					Name: b.name,
					Args: json.RawMessage(argsStr),
				},
			})
		}
	}

	uncachedTok := inTok - cachedTok - cacheWriteTok
	if uncachedTok < 0 {
		uncachedTok = 0
	}
	inRate, cacheWriteRate, cacheReadRate, outRate := anthropicPricingPerMillion(wireModel)
	cost := (float64(uncachedTok)/1_000_000.0)*inRate +
		(float64(cacheWriteTok)/1_000_000.0)*cacheWriteRate +
		(float64(cachedTok)/1_000_000.0)*cacheReadRate +
		(float64(outTok)/1_000_000.0)*outRate
	return GenerateResult{
		Parts:        parts,
		InputTokens:  inTok,
		CachedTokens: cachedTok,
		OutputTokens: outTok,
		CostUSD:      cost,
	}, nil
}

// EstimateAnthropicCostUSD estimates USD cost for an Anthropic API step from token counts.
func EstimateAnthropicCostUSD(model string, inputTokens, cacheWriteTokens, cacheReadTokens, outputTokens int64) float64 {
	inRate, cacheWriteRate, cacheReadRate, outRate := anthropicPricingPerMillion(model)
	if inputTokens < 0 {
		inputTokens = 0
	}
	if cacheWriteTokens < 0 {
		cacheWriteTokens = 0
	}
	if cacheReadTokens < 0 {
		cacheReadTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	return (float64(inputTokens)/1_000_000.0)*inRate +
		(float64(cacheWriteTokens)/1_000_000.0)*cacheWriteRate +
		(float64(cacheReadTokens)/1_000_000.0)*cacheReadRate +
		(float64(outputTokens)/1_000_000.0)*outRate
}

func buildAnthropicPayload(req GenerateRequest) (string, map[string]any) {
	_, wireModel := SplitProviderModel(req.Model)
	if wireModel == "" {
		wireModel = "claude-sonnet-4-6"
	}

	var msgs []map[string]any
	for _, m := range req.Messages {
		role := "user"
		if m.Role == "model" {
			role = "assistant"
		}
		var blocks []map[string]any
		prefix := ""
		if m.Role == "compaction_summary" {
			prefix = "[CONVERSATION COMPACTION SUMMARY]\n"
		}

		for _, p := range m.Parts {
			switch {
			case p.Thought && p.ThoughtSignature != "":
				blocks = append(blocks, map[string]any{
					"type":      "thinking",
					"thinking":  p.Text,
					"signature": p.ThoughtSignature,
				})
			case p.FunctionCall != nil:
				cid := p.FunctionCall.ID
				if cid == "" {
					cid = "toolu_" + uuid.NewString()[:8]
				}
				var inputObj any = map[string]any{}
				if len(p.FunctionCall.Args) > 0 {
					_ = json.Unmarshal(p.FunctionCall.Args, &inputObj)
				}
				blocks = append(blocks, map[string]any{
					"type":  "tool_use",
					"id":    cid,
					"name":  p.FunctionCall.Name,
					"input": inputObj,
				})
			case p.FunctionResponse != nil:
				outBytes, _ := json.Marshal(p.FunctionResponse.Response)
				blocks = append(blocks, map[string]any{
					"type":        "tool_result",
					"tool_use_id": p.FunctionResponse.ID,
					"content":     string(outBytes),
				})
			case p.BlobRef != nil && req.BlobResolver != nil:
				mime, raw, err := req.BlobResolver(p.BlobRef.SHA256)
				if err == nil && len(raw) > 0 {
					if mime == "" {
						mime = "image/png"
					}
					blocks = append(blocks, map[string]any{
						"type": "image",
						"source": map[string]string{
							"type":       "base64",
							"media_type": mime,
							"data":       base64.StdEncoding.EncodeToString(raw),
						},
					})
				}
			case !p.Thought && strings.TrimSpace(prefix+p.Text) != "":
				t := prefix + p.Text
				prefix = ""
				blocks = append(blocks, map[string]any{
					"type": "text",
					"text": t,
				})
			}
		}
		if len(blocks) == 0 {
			continue
		}
		if n := len(msgs); n > 0 && msgs[n-1]["role"] == role {
			if prevBlocks, ok := msgs[n-1]["content"].([]map[string]any); ok {
				msgs[n-1]["content"] = append(prevBlocks, blocks...)
				continue
			}
		}
		msgs = append(msgs, map[string]any{"role": role, "content": blocks})
	}

	// Place an ephemeral cache breakpoint on the last cacheable block of the
	// conversation tail so multi-turn agent loops reuse the full prefix cache.
	markLastCacheableMessageBlock(msgs)

	maxTokens := req.MaxOutputTokens
	if maxTokens <= 0 || maxTokens > 32_000 {
		maxTokens = 16_384
	}

	payload := map[string]any{
		"model":      wireModel,
		"max_tokens": maxTokens,
		"messages":   msgs,
		"stream":     true,
	}
	if strings.TrimSpace(req.SystemPrompt) != "" {
		payload["system"] = []map[string]any{
			{
				"type":          "text",
				"text":          req.SystemPrompt,
				"cache_control": map[string]string{"type": "ephemeral"},
			},
		}
	}

	eff := strings.ToLower(strings.TrimSpace(req.Effort))
	if eff != "" && eff != "minimal" && eff != "none" {
		budget := 8192
		switch eff {
		case "low":
			budget = 2048
		case "high":
			budget = 16000
		case "xhigh":
			budget = 24000
			if maxTokens <= budget {
				maxTokens = 32000
				payload["max_tokens"] = maxTokens
			}
		}
		if maxTokens <= budget {
			maxTokens = budget + 4096
			payload["max_tokens"] = maxTokens
		}
		payload["thinking"] = map[string]any{
			"type":          "enabled",
			"budget_tokens": budget,
		}
	}

	if len(req.Tools) > 0 {
		var toolsWire []map[string]any
		for _, ts := range req.Tools {
			toolsWire = append(toolsWire, map[string]any{
				"name":         ts.Name,
				"description":  ts.Description,
				"input_schema": ts.Parameters,
			})
		}
		toolsWire[len(toolsWire)-1]["cache_control"] = map[string]string{"type": "ephemeral"}
		payload["tools"] = toolsWire
	}

	return wireModel, payload
}

func markLastCacheableMessageBlock(msgs []map[string]any) {
	for i := len(msgs) - 1; i >= 0; i-- {
		blocks, ok := msgs[i]["content"].([]map[string]any)
		if !ok {
			continue
		}
		for j := len(blocks) - 1; j >= 0; j-- {
			btype, _ := blocks[j]["type"].(string)
			if btype == "thinking" || btype == "redacted_thinking" {
				continue
			}
			if btype == "text" {
				if txt, _ := blocks[j]["text"].(string); strings.TrimSpace(txt) == "" {
					continue
				}
			}
			blocks[j]["cache_control"] = map[string]string{"type": "ephemeral"}
			return
		}
	}
}

func anthropicPricingPerMillion(wireModel string) (input, cacheWrite, cacheRead, output float64) {
	lower := strings.ToLower(wireModel)
	switch {
	case strings.Contains(lower, "haiku-4-5") || strings.Contains(lower, "haiku-4.5"):
		return 1.00, 1.25, 0.10, 5.00
	case strings.Contains(lower, "haiku"):
		return 0.80, 1.00, 0.08, 4.00
	case strings.Contains(lower, "opus"):
		// Opus 4.5 / 4.6 / 5.x ($5/$6.25/$0.50/$25) vs Opus 4 / 4.1 ($15/$18.75/$1.50/$75).
		if strings.Contains(lower, "opus-4-0") || strings.Contains(lower, "opus-4-1") || strings.Contains(lower, "opus-4.0") || strings.Contains(lower, "opus-4.1") {
			return 15.00, 18.75, 1.50, 75.00
		}
		return 5.00, 6.25, 0.50, 25.00
	default:
		return 3.00, 3.75, 0.30, 15.00
	}
}
