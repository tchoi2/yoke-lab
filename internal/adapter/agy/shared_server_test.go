package agy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
)

// TestAgyRealBinaryHeadlessTurnStaysStandalone guards the agy 1.6 shared-server
// feature (`agy server`, --server/--no-server). yoke's per-turn headless
// invocation must never attach to or start a shared server: the server's lock
// and discovery files live under the per-agent isolated HOME, which yoke wipes
// before every turn, and from agy 1.6.0 yoke also passes --no-server
// explicitly. After a real turn (run with exactly that argv) there must be no
// cli-server.* publication file in the isolated HOME.
func TestAgyRealBinaryHeadlessTurnStaysStandalone(t *testing.T) {
	clearAgyHostEnv(t)
	agyBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not found on PATH")
	}
	hostVer, err := DetectAndVerifyAgyVersion(context.Background(), agyBin)
	if err != nil {
		t.Fatalf("host agy not supported: %v", err)
	}
	wantNoServer := AgyVersionAtLeast(hostVer, 1, 6, 0)
	got := false
	for _, a := range BuildHeadlessArgsForVersion(adapter.PolicyProfile{Model: "m"}, "", "", "", hostVer) {
		if a == "--server" {
			t.Fatalf("headless argv must never pass --server: %v", a)
		}
		if a == "--no-server" {
			got = true
		}
	}
	if got != wantNoServer {
		t.Fatalf("agy %s: --no-server present=%v, want %v", hostVer, got, wantNoServer)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"turn-ok"}}]}`+"\n\n")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer ts.Close()

	homeRoot := t.TempDir()
	adp, err := New(Config{Binary: agyBin, Store: openTestStore(t), HomeRootDir: homeRoot})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agt-standalone", SessionID: "ses-standalone", WorkDir: t.TempDir(),
		Policy: adapter.PolicyProfile{
			Model: "gemini-2.5-pro",
			Env: map[string]string{
				"AGY_LLM_GATEWAY_URL":           ts.URL,
				"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
				"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
			},
		},
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-standalone", TaskID: "t1", Prompt: "hello"}, nil)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("turn failed: status=%s err=%v", out.Status, err)
	}
	hits, _ := filepath.Glob(filepath.Join(homeRoot, "*", ".gemini", "antigravity-cli", "cli-server*"))
	if len(hits) > 0 {
		t.Fatalf("headless turn published shared-server files in the isolated HOME: %v", hits)
	}
}

// TestBuildHeadlessArgsNoServerByVersion pins when --no-server is passed:
// only on agy 1.6.0 or later, never on 1.5.x (where the flag is unknown), and
// --server is never passed.
func TestBuildHeadlessArgsNoServerByVersion(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"1.5.31", false}, {"1.5.32", false}, {"1.5.99", false}, {"", false}, {"garbage", false},
		{"1.6.0", true}, {"1.6.1", true}, {"1.6.2", true}, {"1.10.0", true}, {"2.0.0", true},
		{"1.6.1-rc1", true}, {" 1.6.1\n", true},
	}
	for _, tc := range cases {
		args := BuildHeadlessArgsForVersion(adapter.PolicyProfile{Model: "m", PermissionMode: "default"}, "conv", "/s.json", "agent", tc.ver)
		got := false
		for _, a := range args {
			if a == "--server" {
				t.Errorf("%q: --server must never be passed: %v", tc.ver, args)
			}
			if a == "--no-server" {
				got = true
			}
		}
		if got != tc.want {
			t.Errorf("version %q: --no-server present=%v, want %v (argv %v)", tc.ver, got, tc.want, args)
		}
	}
	// The legacy builders target 1.5.x and must stay unchanged.
	for _, a := range BuildHeadlessArgsWithAgent(adapter.PolicyProfile{Model: "m"}, "", "", "x") {
		if a == "--no-server" {
			t.Errorf("BuildHeadlessArgsWithAgent must not pass --no-server")
		}
	}
}
