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

type OpenAIProvider struct {
	providerName string
	baseURL      string
	apiKeyFn     func() string
	isLocal      bool
	httpClient   *http.Client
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
	}
}

func (p *OpenAIProvider) ContextWindow(model string) int {
	return LookupModel(model).ContextWindow
}

// DiscoverModels queries GET <baseURL>/models (supporting vLLM & llama-swap metadata!).
func (p *OpenAIProvider) DiscoverModels(ctx context.Context) ([]ModelSpec, error) {
	dCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(dCtx, http.MethodGet, p.baseURL+"/models", nil)
	if err != nil {
		return nil, err
	}
	if key := p.apiKeyFn(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Data []struct {
			ID            string `json:"id"`
			ContextWindow int    `json:"context_window"`
			ContextLength int    `json:"context_length"`
			Status        *struct {
				Value string `json:"value"`
			} `json:"status"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}

	var specs []ModelSpec
	for _, item := range parsed.Data {
		if strings.TrimSpace(item.ID) == "" {
			continue
		}
		win := item.ContextWindow
		if win <= 0 {
			win = item.ContextLength
		}
		if win <= 0 {
			win = 262_144
		}
		fullID := p.providerName + "/" + item.ID
		lbl := strings.Title(p.providerName) + " · " + item.ID
		if item.Status != nil && item.Status.Value == "loaded" {
			lbl += " ●"
		}
		efforts := []string{"minimal", "high"}
		if !p.isLocal {
			efforts = []string{"low", "medium", "high"}
		}
		specs = append(specs, ModelSpec{
			ID:               fullID,
			Provider:         p.providerName,
			Label:            lbl,
			ContextWindow:    win,
			DefaultMaxOutput: 16_384,
			Efforts:          efforts,
			DefaultEffort:    "high",
			Available:        true,
		})
	}
	// Put loaded models first for instant zero-swap latency!
	sort.SliceStable(specs, func(i, j int) bool {
		li := strings.HasSuffix(specs[i].Label, "●")
		lj := strings.HasSuffix(specs[j].Label, "●")
		if li != lj {
			return li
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
		return GenerateResult{}, fmt.Errorf("%s API key is not set (configure in Web UI Settings -> Provider Keys or ~/.config/tawl/env)", strings.ToUpper(p.providerName))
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

	var msgs []oaiMessageWire
	if strings.TrimSpace(req.SystemPrompt) != "" {
		msgs = append(msgs, oaiMessageWire{Role: "system", Content: req.SystemPrompt})
	}

	for _, m := range req.Messages {
		if m.Role == "model" {
			var txt strings.Builder
			var tcs []oaiToolCallWire
			for _, part := range m.Parts {
				if part.FunctionCall != nil {
					callID := part.FunctionCall.ID
					if callID == "" {
						callID = "call_" + uuid.NewString()[:8]
					}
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
				callID := part.FunctionResponse.ID
				if callID == "" {
					callID = part.FunctionResponse.Name
				}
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
		enableThink := req.Effort != "minimal" && req.Effort != "none"
		payload["chat_template_kwargs"] = map[string]any{"enable_thinking": enableThink}
	} else if maxOut > 0 {
		if maxOut > 32_768 {
			maxOut = 32_768
		}
		lowM := strings.ToLower(wireModel)
		if strings.HasPrefix(lowM, "o1") || strings.HasPrefix(lowM, "o3") || strings.HasPrefix(lowM, "o4") || strings.HasPrefix(lowM, "gpt-5") {
			eff := req.Effort
			if eff == "xhigh" {
				eff = "high"
			} else if eff == "minimal" || eff == "" {
				eff = "medium"
			}
			payload["reasoning_effort"] = eff
		}
	}
	if maxOut > 0 {
		payload["max_tokens"] = maxOut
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

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		return GenerateResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")
	if apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return GenerateResult{}, fmt.Errorf("%s connection error (%s): %w", p.providerName, p.baseURL, err)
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

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		dataStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if dataStr == "" || dataStr == "[DONE]" {
			continue
		}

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
		return GenerateResult{}, err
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

	cost := 0.0
	if !p.isLocal {
		cost = (float64(inTok)/1_000_000.0)*2.00 + (float64(outTok)/1_000_000.0)*8.00
	}
	return GenerateResult{
		Parts:        parts,
		InputTokens:  inTok,
		CachedTokens: cachedTok,
		OutputTokens: outTok,
		CostUSD:      cost,
	}, nil
}
