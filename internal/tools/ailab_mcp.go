package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/provider"
)

// VaultMCPClient is a loopback HTTP JSON-RPC 2.0 MCP client targeting `lab-tools`
// (`127.0.0.1:8002/mcp/vault`) with per-user `X-Lab-User-Key`, `X-Session-Vaults`,
// and `X-Session-Egress` headers.
type VaultMCPClient struct {
	BaseURL       string
	UserKey       string
	SessionID     string
	SessionVaults []string
	SessionEgress string

	listClient *http.Client
	callClient *http.Client

	mu          sync.Mutex
	cachedSpecs []provider.ToolSpec
	cachedNames map[string]bool
	cachedAt    time.Time
}

// NewVaultMCPClient creates a loopback MCP client bound strictly to one session's vaults & egress mode.
func NewVaultMCPClient(baseURL, userKey, sessionID string, vaults []string, egress string) *VaultMCPClient {
	return &VaultMCPClient{
		BaseURL:       strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		UserKey:       strings.TrimSpace(userKey),
		SessionID:     strings.TrimSpace(sessionID),
		SessionVaults: append([]string(nil), vaults...),
		SessionEgress: strings.TrimSpace(egress),
		listClient:    &http.Client{Timeout: 8 * time.Second},
		// Gate-3 Airlock calls block server-side awaiting human approval (up to 30m TTL) + cloud oracle.
		callClient: &http.Client{Timeout: 35 * time.Minute},
	}
}

func (c *VaultMCPClient) doRPC(ctx context.Context, client *http.Client, method string, params any) (json.RawMessage, error) {
	if c == nil || c.BaseURL == "" || c.UserKey == "" || len(c.SessionVaults) == 0 {
		return nil, fmt.Errorf("vault MCP not configured for this session")
	}
	reqBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/mcp/vault", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Lab-User-Key", c.UserKey)
	req.Header.Set("X-Session-Vaults", strings.Join(c.SessionVaults, ","))
	req.Header.Set("X-Session-Egress", c.SessionEgress)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("vault MCP HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if env.Error != nil {
		return nil, fmt.Errorf("vault MCP error %d: %s", env.Error.Code, env.Error.Message)
	}
	return env.Result, nil
}

// ListTools fetches (and caches for 60s) the exact MCP tools authorized by lab-tools for this session.
func (c *VaultMCPClient) ListTools(ctx context.Context) ([]provider.ToolSpec, error) {
	if c == nil || c.UserKey == "" || len(c.SessionVaults) == 0 {
		return nil, nil
	}
	c.mu.Lock()
	if c.cachedSpecs != nil && time.Since(c.cachedAt) < 60*time.Second {
		out := append([]provider.ToolSpec(nil), c.cachedSpecs...)
		c.mu.Unlock()
		return out, nil
	}
	c.mu.Unlock()

	raw, err := c.doRPC(ctx, c.listClient, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	specs := make([]provider.ToolSpec, 0, len(parsed.Tools))
	names := make(map[string]bool, len(parsed.Tools))
	for _, t := range parsed.Tools {
		if t.Name == "" {
			continue
		}
		specs = append(specs, provider.ToolSpec{
			Name:        t.Name,
			Description: t.Description,
			Parameters:  t.InputSchema,
		})
		names[t.Name] = true
	}
	c.mu.Lock()
	c.cachedSpecs = specs
	c.cachedNames = names
	c.cachedAt = time.Now()
	c.mu.Unlock()
	return specs, nil
}

// HasTool reports whether `name` is provided by this session's loopback Vault MCP server.
func (c *VaultMCPClient) HasTool(ctx context.Context, name string) bool {
	if c == nil || c.UserKey == "" || len(c.SessionVaults) == 0 {
		return false
	}
	c.mu.Lock()
	if c.cachedNames != nil && time.Since(c.cachedAt) < 60*time.Second {
		ok := c.cachedNames[name]
		c.mu.Unlock()
		return ok
	}
	c.mu.Unlock()
	if _, err := c.ListTools(ctx); err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cachedNames[name]
}

// CallTool executes an authorized loopback Vault MCP tool call on `lab-tools`.
func (c *VaultMCPClient) CallTool(ctx context.Context, name string, rawArgs json.RawMessage) (ExecOutput, error) {
	argsMap := map[string]any{}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &argsMap)
	}
	if c.SessionID != "" {
		if _, exists := argsMap["session_id"]; !exists {
			argsMap["session_id"] = c.SessionID
		}
	}
	raw, err := c.doRPC(ctx, c.callClient, "tools/call", map[string]any{
		"name":      name,
		"arguments": argsMap,
	})
	if err != nil {
		return ExecOutput{}, err
	}
	var res struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return ExecOutput{OutputText: string(raw)}, nil
	}
	var parts []string
	for _, p := range res.Content {
		if p.Text != "" {
			parts = append(parts, p.Text)
		}
	}
	return ExecOutput{
		OutputText: strings.Join(parts, "\n"),
		IsError:    res.IsError,
	}, nil
}
