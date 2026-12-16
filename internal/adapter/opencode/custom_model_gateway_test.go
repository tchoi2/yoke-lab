package opencode

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
)

// TestRemoteRunCustomModelAcceptedByRealOpencode drives the real `opencode run --standalone`
// binary against a local fake gateway with a model ID that is NOT in opencode's built-in
// catalog. Before the fix opencode failed immediately with "Model unavailable: <ref>". The test
// skips cleanly when no `opencode` binary is on PATH (it needs the real v2 binary; there is no
// way to fake the catalog check).
func TestRemoteRunCustomModelAcceptedByRealOpencode(t *testing.T) {
	bin, err := exec.LookPath("opencode")
	if err != nil {
		t.Skipf("opencode binary not found in PATH: %v", err)
	}

	const customID = "custom-gateway-model-1"
	var (
		mu     sync.Mutex
		models []string
		paths  []string
	)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &req)
		mu.Lock()
		models = append(models, req.Model)
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		emitMockTextResponse(w, w.(http.Flusher), "resp_cm_1", "item_cm_1", "CUSTOM_MODEL_OK")
	}))
	defer gw.Close()

	run := func(t *testing.T, modelRef string) (string, error) {
		t.Helper()
		cp, cerr := CompilePolicyForRemoteRun(adapter.PolicyProfile{
			Model:          modelRef,
			PermissionMode: "bypassPermissions",
		}, "/workspace", "openai", gw.URL)
		if cerr != nil {
			t.Fatalf("CompilePolicyForRemoteRun: %v", cerr)
		}
		root := t.TempDir()
		cfgDir := filepath.Join(root, "cfg", "opencode")
		work := filepath.Join(root, "work")
		for _, d := range []string{cfgDir, work, filepath.Join(root, "home"), filepath.Join(root, "data"), filepath.Join(root, "state"), filepath.Join(root, "cache")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "opencode.json"), cp.ConfigJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "run", "--standalone", "--format", "json", "--model", modelRef, "hello")
		cmd.Dir = work
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + filepath.Join(root, "home"),
			"XDG_CONFIG_HOME=" + filepath.Join(root, "cfg"),
			"XDG_DATA_HOME=" + filepath.Join(root, "data"),
			"XDG_STATE_HOME=" + filepath.Join(root, "state"),
			"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
			"OPENCODE_DISABLE_PROJECT_CONFIG=true",
			"OPENCODE_DISABLE_AUTOUPDATE=true",
			"OPENCODE_DISABLE_MODELS_FETCH=true",
			"OPENAI_API_KEY=placeholder-key",
			"PWD=" + work,
		}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}

	for _, ref := range []string{"openai/" + customID, "openai/gpt-4o"} {
		mu.Lock()
		models, paths = nil, nil
		mu.Unlock()
		out, err := run(t, ref)
		if strings.Contains(out, "Model unavailable") {
			t.Fatalf("%s: opencode rejected the model: %s", ref, out)
		}
		if err != nil {
			t.Fatalf("%s: opencode run failed: %v\n%s", ref, err, out)
		}
		if !strings.Contains(out, "CUSTOM_MODEL_OK") {
			t.Fatalf("%s: turn did not complete with the gateway reply:\n%s", ref, out)
		}
		want := strings.TrimPrefix(ref, "openai/")
		mu.Lock()
		sawModel := containsString(models, want)
		sawResponses := containsString(paths, "/v1/responses")
		mu.Unlock()
		if !sawModel {
			t.Fatalf("%s: gateway never saw model %q; saw %v", ref, want, models)
		}
		if !sawResponses {
			t.Fatalf("%s: expected Responses API path /v1/responses, saw %v", ref, paths)
		}
	}
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
