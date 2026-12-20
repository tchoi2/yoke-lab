package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/store"
)

func (p *AgyCLIProvider) resolveRunnerSocket() string {
	if p == nil || p.RunnerSocketFn == nil {
		return ""
	}
	return strings.TrimSpace(p.RunnerSocketFn())
}

func (p *AgyCLIProvider) isRunnerReady(sock string) (bool, string) {
	if _, err := os.Stat(sock); err != nil {
		return false, fmt.Sprintf("agy-runner socket unavailable (%s)", sock)
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	resp, err := client.Get("http://unix/health")
	if err != nil {
		return false, fmt.Sprintf("agy-runner health failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("agy-runner health HTTP %d", resp.StatusCode)
	}
	return true, "isolated agy-runner (" + sock + ")"
}

func buildRunnerPrompt(req GenerateRequest) string {
	var sb strings.Builder
	if sp := strings.TrimSpace(req.SystemPrompt); sp != "" {
		sb.WriteString("[System Instructions]\n")
		sb.WriteString(sp)
		sb.WriteString("\n\n")
	}
	if len(req.Tools) > 0 {
		sb.WriteString("[Note: You are responding inside a yoke-lab cloud chat session. Answer directly and concisely.]\n\n")
	}
	for _, msg := range req.Messages {
		role := strings.ToUpper(strings.TrimSpace(msg.Role))
		if role == "" {
			role = "USER"
		}
		var parts []string
		for _, pt := range msg.Parts {
			if pt.Text != "" && !pt.Thought {
				parts = append(parts, pt.Text)
			} else if pt.FunctionCall != nil {
				parts = append(parts, fmt.Sprintf("[Tool Call %s(%s)]", pt.FunctionCall.Name, string(pt.FunctionCall.Args)))
			} else if pt.FunctionResponse != nil {
				rb, _ := json.Marshal(pt.FunctionResponse.Response)
				parts = append(parts, fmt.Sprintf("[Tool Result %s: %s]", pt.FunctionResponse.Name, string(rb)))
			}
		}
		if len(parts) > 0 {
			sb.WriteString(role)
			sb.WriteString(": ")
			sb.WriteString(strings.Join(parts, "\n"))
			sb.WriteString("\n\n")
		}
	}
	return strings.TrimSpace(sb.String())
}

func (p *AgyCLIProvider) generateViaRunnerSocket(ctx context.Context, sock string, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error) {
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 600
	}
	wireModel := mapToAgyWireModel(req.Model, req.Effort)
	payload, err := json.Marshal(map[string]any{
		"prompt":      buildRunnerPrompt(req),
		"model":       wireModel,
		"effort":      req.Effort,
		"timeout_sec": timeoutSec,
	})
	if err != nil {
		return GenerateResult{}, err
	}

	httpClient := &http.Client{
		Timeout: time.Duration(timeoutSec+30) * time.Second,
		Transport: &http.Transport{
			DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dCtx, "unix", sock)
			},
		},
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/turn", bytes.NewReader(payload))
	if err != nil {
		return GenerateResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return GenerateResult{}, fmt.Errorf("agy-runner turn request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return GenerateResult{}, fmt.Errorf("agy-runner HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var streamedText strings.Builder
	var finalLine agyStreamLine
	var runnerErr string

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var raw map[string]any
		if json.Unmarshal(line, &raw) == nil {
			if ev, _ := raw["event"].(string); ev == "runner_error" {
				if eMsg, _ := raw["error"].(string); eMsg != "" {
					runnerErr = eMsg
				}
				continue
			}
		}
		var ev agyStreamLine
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev.StepUpdate != nil && ev.StepUpdate.TextDelta != "" {
			if strings.Contains(strings.ToLower(ev.StepUpdate.StepType), "think") {
				if cb.OnThoughtDelta != nil {
					cb.OnThoughtDelta(ev.StepUpdate.TextDelta)
				}
			} else {
				streamedText.WriteString(ev.StepUpdate.TextDelta)
				if cb.OnTextDelta != nil {
					cb.OnTextDelta(ev.StepUpdate.TextDelta)
				}
			}
		}
		if ev.Result != nil {
			finalLine = ev
		}
	}

	if finalLine.Result != nil && strings.TrimSpace(finalLine.Result.Error) != "" {
		return GenerateResult{}, fmt.Errorf("agy error: %s", finalLine.Result.Error)
	}
	if runnerErr != "" && streamedText.Len() == 0 && (finalLine.Result == nil || finalLine.Result.Response == "") {
		return GenerateResult{}, fmt.Errorf("agy-runner failed: %s", runnerErr)
	}

	finalText := streamedText.String()
	if finalText == "" && finalLine.Result != nil {
		finalText = finalLine.Result.Response
		if finalText != "" && cb.OnTextDelta != nil {
			cb.OnTextDelta(finalText)
		}
	}

	res := GenerateResult{
		Parts:       []store.MessagePart{{Text: finalText}},
		PricingKind: PricingCapacityBilled,
	}
	if finalLine.Result != nil && finalLine.Result.Usage != nil {
		res.InputTokens = finalLine.Result.Usage.InputTokens
		res.OutputTokens = finalLine.Result.Usage.OutputTokens + finalLine.Result.Usage.ThinkingTokens
		res.CachedTokens = finalLine.Result.Usage.CacheReadTokens
	}
	return res, nil
}
