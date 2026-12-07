package fakeopencode

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFakeOpenCodeServerV2AuthConfigPermissionsPersistenceAndFork(t *testing.T) {
	stateDir := t.TempDir()
	cfgDir := filepath.Join(t.TempDir(), "opencode")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "opencode.json")
	cfgContent := `{"update":"disable","share":"disabled","mcp":{"servers":{}},"policies":[{"action":"mcp.use","resource":"*","effect":"deny"}]}`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}

	const password = "test-v2-secret-password"
	srv1, err := NewServer(Options{
		StateDir:   stateDir,
		ConfigPath: cfgPath,
		Password:   password,
	})
	if err != nil {
		t.Fatalf("NewServer 1: %v", err)
	}
	ts1 := httptest.NewServer(srv1.Handler())

	authReq := func(method, url string, body string) *http.Request {
		var r *http.Request
		if body != "" {
			r, _ = http.NewRequest(method, url, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r, _ = http.NewRequest(method, url, nil)
		}
		r.SetBasicAuth("opencode", password)
		return r
	}

	// 1. Unauthenticated /api/info MUST return 401 UnauthorizedError.
	unauthResp, err := http.Get(ts1.URL + "/api/info")
	if err != nil {
		t.Fatalf("unauth GET /api/info: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauthResp.StatusCode)
	}

	// 2. Authenticated /api/info and /api/config succeed.
	resp, err := http.DefaultClient.Do(authReq(http.MethodGet, ts1.URL+"/api/info", ""))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("auth /api/info: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	cfgResp, err := http.DefaultClient.Do(authReq(http.MethodGet, ts1.URL+"/api/config", ""))
	if err != nil || cfgResp.StatusCode != http.StatusOK {
		t.Fatalf("auth /api/config: err=%v status=%v", err, cfgResp)
	}
	var cfgEntries []map[string]any
	if err := json.NewDecoder(cfgResp.Body).Decode(&cfgEntries); err != nil || len(cfgEntries) == 0 {
		t.Fatalf("decode /api/config: entries=%+v err=%v", cfgEntries, err)
	}
	_ = cfgResp.Body.Close()

	// 3. Create session with Permission.Ruleset denying shell/bash and allowing read.
	createBody := `{"id":"ses_1","title":"demo","permissions":[{"action":"*","resource":"*","effect":"deny"},{"action":"read","resource":"*","effect":"allow"},{"action":"shell","resource":"*","effect":"deny"},{"action":"bash","resource":"*","effect":"deny"}]}`
	resp, err = http.DefaultClient.Do(authReq(http.MethodPost, ts1.URL+"/api/session", createBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("create session: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// 4. Subscribe to SSE before posting prompts.
	sseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts1.URL+"/api/event", nil)
	sseReq.SetBasicAuth("opencode", password)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("subscribe SSE: err=%v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()

	sc := bufio.NewScanner(sseResp.Body)
	waitSucceeded := func() {
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var ev struct {
				Type string `json:"type"`
			}
			if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev) == nil {
				if ev.Type == "session.execution.succeeded" {
					return
				}
			}
		}
		t.Fatalf("did not observe session.execution.succeeded")
	}

	// Post REMEMBER, TOOL:shell (must be denied!), TOOL:read (must succeed!).
	for _, prompt := range []string{"REMEMBER:NOVA-42", "TOOL:shell", "TOOL:read"} {
		body, _ := json.Marshal(map[string]any{"text": prompt, "delivery": "queue"})
		r, perr := http.DefaultClient.Do(authReq(http.MethodPost, ts1.URL+"/api/session/ses_1/prompt", string(body)))
		if perr != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("post prompt %q: err=%v status=%v", prompt, perr, r)
		}
		_ = r.Body.Close()
		waitSucceeded()
	}

	if !slices.Contains(srv1.DeniedToolAttempts("ses_1"), "shell") {
		t.Fatalf("expected shell in DeniedToolAttempts, got %v", srv1.DeniedToolAttempts("ses_1"))
	}
	if !slices.Contains(srv1.ExecutedTools("ses_1"), "read") {
		t.Fatalf("expected read in ExecutedTools, got %v", srv1.ExecutedTools("ses_1"))
	}
	if slices.Contains(srv1.ExecutedTools("ses_1"), "shell") {
		t.Fatalf("shell must never execute when denied: %v", srv1.ExecutedTools("ses_1"))
	}

	// 5. Fork with strict v2 empty body `{}` without mutating source.
	forkReq := authReq(http.MethodPost, ts1.URL+"/api/session/ses_1/fork", `{}`)
	resp, err = http.DefaultClient.Do(forkReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("fork: err=%v status=%v", err, resp)
	}
	var forkEnv struct {
		Data struct {
			ID       string `json:"id"`
			ParentID string `json:"parentID"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&forkEnv); err != nil {
		t.Fatalf("decode fork: %v", err)
	}
	_ = resp.Body.Close()
	forkID := forkEnv.Data.ID
	if !strings.HasPrefix(forkID, "ses_") || forkID == "ses_1" || forkEnv.Data.ParentID != "ses_1" {
		t.Fatalf("unexpected fork response: %+v", forkEnv)
	}

	// Mutate fork memory only; verify source memory remains NOVA-42 across restart.
	mutateBody := bytes.NewBufferString(`{"text":"REMEMBER:FORK-ONLY","delivery":"queue"}`)
	mReq, _ := http.NewRequest(http.MethodPost, ts1.URL+"/api/session/"+forkID+"/prompt", mutateBody)
	mReq.Header.Set("Content-Type", "application/json")
	mReq.SetBasicAuth("opencode", password)
	resp, err = http.DefaultClient.Do(mReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("mutate fork: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()
	waitSucceeded()

	// Restart server pointing at same stateDir and verify persistence & non-mutation.
	cancel()
	srv1.Close()
	ts1.Close()

	srv2, err := NewServer(Options{StateDir: stateDir, Password: password})
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}
	defer srv2.Close()

	src, ok := srv2.GetSessionState("ses_1")
	if !ok || src.Memory != "NOVA-42" || src.TotalCostUSD <= 0 {
		t.Fatalf("source session mutated or lost after restart: ok=%v st=%+v", ok, src)
	}
	forked, ok := srv2.GetSessionState(forkID)
	if !ok || forked.Memory != "FORK-ONLY" || forked.ParentID != "ses_1" {
		t.Fatalf("forked session mismatch: ok=%v st=%+v", ok, forked)
	}
}
