package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/store"
)

type GeminiProvider struct {
	apiKey     string
	baseURL    string
	authHeader string // "" (x-goog-api-key) | "bearer"
	httpClient *http.Client
	maxRetries int
}

func NewGeminiProvider(apiKey, baseURL string, authHeader ...string) *GeminiProvider {
	if baseURL == "" {
		baseURL = "https://generativelanguage.googleapis.com/v1beta"
	}
	mode := ""
	if len(authHeader) > 0 {
		mode = strings.TrimSpace(authHeader[0])
	}
	return &GeminiProvider{
		apiKey:     apiKey,
		baseURL:    strings.TrimRight(baseURL, "/"),
		authHeader: mode,
		httpClient: &http.Client{
			Timeout: 10 * time.Minute,
		},
		maxRetries: 3,
	}
}

func setGeminiAuthHeader(h http.Header, apiKey, authHeader string) {
	if strings.EqualFold(strings.TrimSpace(authHeader), "bearer") {
		h.Set("Authorization", "Bearer "+apiKey)
		return
	}
	h.Set("x-goog-api-key", apiKey)
}

func (g *GeminiProvider) ContextWindow(model string) int {
	return LookupModel(model).ContextWindow
}

// EstimateCostUSD computes USD cost using Gemini tiered pricing (<200k vs >200k + cached discount).
func EstimateCostUSD(model string, inTok, cachedTok, outTok int) float64 {
	m := strings.ToLower(model)
	inPerM := 1.25
	outPerM := 10.00
	if inTok > 200_000 {
		inPerM = 2.50
		outPerM = 15.00
	}
	switch {
	case strings.Contains(m, "flash-lite"):
		inPerM, outPerM = 0.10, 0.40
	case strings.Contains(m, "flash"):
		inPerM, outPerM = 0.30, 2.50
	}
	uncachedIn := inTok - cachedTok
	if uncachedIn < 0 {
		uncachedIn = 0
	}
	// Cached tokens are billed at 25% of standard input rate on Gemini.
	cost := (float64(uncachedIn)/1_000_000.0)*inPerM +
		(float64(cachedTok)/1_000_000.0)*(inPerM*0.25) +
		(float64(outTok)/1_000_000.0)*outPerM
	return cost
}

type geminiPartWire struct {
	Text             string                `json:"text,omitempty"`
	Thought          bool                  `json:"thought,omitempty"`
	ThoughtSignature string                `json:"thoughtSignature,omitempty"`
	FunctionCall     *geminiFuncCallWire   `json:"functionCall,omitempty"`
	FunctionResponse *geminiFuncRespWire   `json:"functionResponse,omitempty"`
	InlineData       *geminiInlineDataWire `json:"inlineData,omitempty"`
}

type geminiFuncCallWire struct {
	ID   string          `json:"id,omitempty"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args,omitempty"`
}

type geminiFuncRespWire struct {
	ID       string         `json:"id,omitempty"`
	Name     string         `json:"name"`
	Response map[string]any `json:"response"`
}

type geminiInlineDataWire struct {
	MimeType string `json:"mimeType"`
	Data     string `json:"data"`
}

type geminiContentWire struct {
	Role  string           `json:"role,omitempty"`
	Parts []geminiPartWire `json:"parts"`
}

type geminiToolDeclWire struct {
	FunctionDeclarations []ToolSpec `json:"functionDeclarations"`
}

type geminiThinkingConfigWire struct {
	ThinkingLevel   string `json:"thinkingLevel,omitempty"`
	ThinkingBudget  *int   `json:"thinkingBudget,omitempty"`
	IncludeThoughts bool   `json:"includeThoughts,omitempty"`
}

type geminiGenConfigWire struct {
	MaxOutputTokens  int                       `json:"maxOutputTokens,omitempty"`
	ResponseMimeType string                    `json:"responseMimeType,omitempty"`
	ResponseSchema   json.RawMessage           `json:"responseSchema,omitempty"`
	ThinkingConfig   *geminiThinkingConfigWire `json:"thinkingConfig,omitempty"`
}

type geminiRequestWire struct {
	SystemInstruction *geminiContentWire   `json:"systemInstruction,omitempty"`
	Contents          []geminiContentWire  `json:"contents"`
	Tools             []geminiToolDeclWire `json:"tools,omitempty"`
	GenerationConfig  *geminiGenConfigWire `json:"generationConfig,omitempty"`
}

type geminiResponseChunk struct {
	Candidates []struct {
		Content struct {
			Role  string           `json:"role"`
			Parts []geminiPartWire `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	UsageMetadata *struct {
		PromptTokenCount        int `json:"promptTokenCount"`
		CachedContentTokenCount int `json:"cachedContentTokenCount"`
		CandidatesTokenCount    int `json:"candidatesTokenCount"`
		ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
}

func buildGeminiPayload(req GenerateRequest) ([]byte, error) {
	var wire geminiRequestWire
	if strings.TrimSpace(req.SystemPrompt) != "" {
		wire.SystemInstruction = &geminiContentWire{
			Parts: []geminiPartWire{{Text: req.SystemPrompt}},
		}
	}

	// Convert messages and coalesce adjacent identical roles so Gemini strict alternation always holds.
	for _, m := range req.Messages {
		role := m.Role
		prefix := ""
		if role == "compaction_summary" {
			role = "user"
			prefix = "[CONVERSATION COMPACTION SUMMARY]\n"
		} else if role != "model" {
			role = "user"
		}

		var wparts []geminiPartWire
		for _, p := range m.Parts {
			var wp geminiPartWire
			switch {
			case p.FunctionCall != nil:
				args := p.FunctionCall.Args
				if len(args) == 0 {
					args = json.RawMessage(`{}`)
				}
				wp.FunctionCall = &geminiFuncCallWire{
					ID:   p.FunctionCall.ID,
					Name: p.FunctionCall.Name,
					Args: args,
				}
				wp.ThoughtSignature = p.ThoughtSignature
			case p.FunctionResponse != nil:
				wp.FunctionResponse = &geminiFuncRespWire{
					ID:       p.FunctionResponse.ID,
					Name:     p.FunctionResponse.Name,
					Response: p.FunctionResponse.Response,
				}
			case p.BlobRef != nil && req.BlobResolver != nil:
				mime, raw, err := req.BlobResolver(p.BlobRef.SHA256)
				if err == nil && len(raw) > 0 {
					if mime == "" {
						mime = p.BlobRef.MimeType
					}
					wp.InlineData = &geminiInlineDataWire{
						MimeType: mime,
						Data:     base64.StdEncoding.EncodeToString(raw),
					}
				}
			default:
				txt := p.Text
				if prefix != "" {
					txt = prefix + txt
					prefix = ""
				}
				wp.Text = txt
				wp.Thought = p.Thought
				wp.ThoughtSignature = p.ThoughtSignature
			}
			wparts = append(wparts, wp)
		}
		if len(wparts) == 0 {
			continue
		}
		if n := len(wire.Contents); n > 0 && wire.Contents[n-1].Role == role {
			wire.Contents[n-1].Parts = append(wire.Contents[n-1].Parts, wparts...)
		} else {
			wire.Contents = append(wire.Contents, geminiContentWire{
				Role:  role,
				Parts: wparts,
			})
		}
	}

	if len(req.Tools) > 0 {
		wire.Tools = []geminiToolDeclWire{{FunctionDeclarations: req.Tools}}
	}

	var genCfg geminiGenConfigWire
	hasGenCfg := false
	if req.MaxOutputTokens > 0 {
		genCfg.MaxOutputTokens = req.MaxOutputTokens
		hasGenCfg = true
	}
	if len(req.OutputSchema) > 0 {
		genCfg.ResponseMimeType = "application/json"
		genCfg.ResponseSchema = req.OutputSchema
		hasGenCfg = true
	}
	if strings.TrimSpace(req.Effort) != "" {
		eff := NormalizeEffort(req.Model, req.Effort)
		mdl := strings.ToLower(req.Model)
		if strings.HasPrefix(mdl, "gemini-2.5") {
			budget := 8192
			switch eff {
			case "minimal":
				budget = 1024
			case "low":
				budget = 4096
			case "high", "xhigh":
				budget = 24576
			}
			genCfg.ThinkingConfig = &geminiThinkingConfigWire{
				ThinkingBudget:  &budget,
				IncludeThoughts: true,
			}
		} else {
			genCfg.ThinkingConfig = &geminiThinkingConfigWire{
				ThinkingLevel:   eff,
				IncludeThoughts: true,
			}
		}
		hasGenCfg = true
	}
	if hasGenCfg {
		wire.GenerationConfig = &genCfg
	}
	return json.Marshal(wire)
}

func (g *GeminiProvider) resolveAPIKey() string {
	if g.apiKey != "" {
		return g.apiKey
	}
	if cfg, err := config.Load(""); err == nil && cfg.GeminiAPIKey != "" {
		return cfg.GeminiAPIKey
	}
	return ""
}

func (g *GeminiProvider) GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error) {
	apiKey := g.resolveAPIKey()
	if apiKey == "" {
		return GenerateResult{}, errors.New("GEMINI_API_KEY is not set (export GEMINI_API_KEY=... or set gemini_api_key in ~/.config/yoke/config.toml)")
	}
	model := req.Model
	if model == "" {
		model = "gemini-4-neon"
	}
	if req.TimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutSec)*time.Second)
		defer cancel()
	}
	req.Model = model
	bodyBytes, err := buildGeminiPayload(req)
	if err != nil {
		return GenerateResult{}, fmt.Errorf("encode gemini payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/models/%s:streamGenerateContent?alt=sse", g.baseURL, model)

	var lastErr error
	for attempt := 0; attempt <= g.maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(300*(1<<attempt)+rand.IntN(250)) * time.Millisecond
			select {
			case <-ctx.Done():
				return GenerateResult{}, ctx.Err()
			case <-time.After(backoff):
			}
		}

		res, retryable, err := g.doStreamOnce(ctx, apiKey, endpoint, model, bodyBytes, cb)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retryable || ctx.Err() != nil {
			break
		}
	}
	return GenerateResult{}, lastErr
}

func (g *GeminiProvider) doStreamOnce(ctx context.Context, apiKey, endpoint, model string, bodyBytes []byte, cb StreamCallbacks) (GenerateResult, bool, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return GenerateResult{}, false, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")
	setGeminiAuthHeader(httpReq.Header, apiKey, g.authHeader)

	resp, err := g.httpClient.Do(httpReq)
	if err != nil {
		return GenerateResult{}, true, fmt.Errorf("gemini http error: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return GenerateResult{}, retryable, fmt.Errorf("gemini HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var out GenerateResult
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var chunk geminiResponseChunk
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			continue
		}
		if chunk.UsageMetadata != nil {
			out.InputTokens = chunk.UsageMetadata.PromptTokenCount
			out.CachedTokens = chunk.UsageMetadata.CachedContentTokenCount
			out.OutputTokens = chunk.UsageMetadata.CandidatesTokenCount + chunk.UsageMetadata.ThoughtsTokenCount
		}
		for _, cand := range chunk.Candidates {
			for _, wp := range cand.Content.Parts {
				if wp.FunctionCall != nil {
					cid := wp.FunctionCall.ID
					if cid == "" {
						cid = "call_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
					}
					args := wp.FunctionCall.Args
					if len(args) == 0 {
						args = json.RawMessage(`{}`)
					}
					out.Parts = append(out.Parts, store.MessagePart{
						ThoughtSignature: wp.ThoughtSignature,
						FunctionCall: &store.FunctionCall{
							ID:   cid,
							Name: wp.FunctionCall.Name,
							Args: args,
						},
					})
					continue
				}
				if wp.Text != "" || wp.ThoughtSignature != "" {
					if wp.Thought {
						if cb.OnThoughtDelta != nil && wp.Text != "" {
							cb.OnThoughtDelta(wp.Text)
						}
					} else if cb.OnTextDelta != nil && wp.Text != "" {
						cb.OnTextDelta(wp.Text)
					}
					// Merge contiguous pure text/thought deltas ONLY when neither carries a distinct thoughtSignature
					n := len(out.Parts)
					if n > 0 && out.Parts[n-1].FunctionCall == nil &&
						out.Parts[n-1].Thought == wp.Thought &&
						out.Parts[n-1].ThoughtSignature == "" && wp.ThoughtSignature == "" {
						out.Parts[n-1].Text += wp.Text
					} else {
						out.Parts = append(out.Parts, store.MessagePart{
							Text:             wp.Text,
							Thought:          wp.Thought,
							ThoughtSignature: wp.ThoughtSignature,
						})
					}
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return out, len(out.Parts) == 0, fmt.Errorf("gemini stream read: %w", err)
	}
	out.CostUSD = EstimateCostUSD(model, out.InputTokens, out.CachedTokens, out.OutputTokens)
	return out, false, nil
}
