package agy

import (
	"context"
	"errors"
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
	"github.com/tchoi2/yoke/internal/store"
)

func TestIsSupportedAgyVersionAllowlist(t *testing.T) {
	for _, v := range []string{"1.5.31", "1.5.32", "1.6.1", " 1.6.1\n"} {
		if !IsSupportedAgyVersion(v) {
			t.Errorf("IsSupportedAgyVersion(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"", "  ", "1.5.30", "1.5.33", "1.5.3", "1.5.320", "v1.5.32", "1.5.32-rc1", "2.0.0", "1.6.0", "1.6.2", "1.6", "1.6.10", "v1.6.1", "1.6.1-rc1"} {
		if IsSupportedAgyVersion(v) {
			t.Errorf("IsSupportedAgyVersion(%q) = true, want false", v)
		}
	}
	err := VerifyAgyVersionString("agy", "1.5.30")
	if !errors.Is(err, ErrAgyVersionUnsupported) {
		t.Fatalf("expected ErrAgyVersionUnsupported, got %v", err)
	}
	for _, v := range SupportedAgyVersions {
		if !strings.Contains(err.Error(), v) {
			t.Errorf("unsupported error %q must list allowed version %s", err.Error(), v)
		}
	}
	if err := VerifyAgyVersionString("agy", ""); !errors.Is(err, ErrAgyVersionUnsupported) {
		t.Fatalf("empty version must fail closed, got %v", err)
	}
}

// TestLocalAgyVersionAllowlistViaStubBinary runs the local version check
// against stub binaries reporting each version.
func TestLocalAgyVersionAllowlistViaStubBinary(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"1.5.30", false}, {"1.5.31", true}, {"1.5.32", true}, {"1.5.33", false},
		{"1.6.0", false}, {"1.6.1", true}, {"1.6.2", false},
	}
	for _, tc := range cases {
		t.Run(tc.ver, func(t *testing.T) {
			stub := filepath.Join(t.TempDir(), "agy-stub.sh")
			script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"" + tc.ver + "\"; exit 0; fi\nexit 0\n"
			if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			got, err := DetectAndVerifyAgyVersion(context.Background(), stub)
			if tc.want {
				if err != nil || got != tc.ver {
					t.Fatalf("want accepted %s, got (%q, %v)", tc.ver, got, err)
				}
				return
			}
			if !errors.Is(err, ErrAgyVersionUnsupported) {
				t.Fatalf("want ErrAgyVersionUnsupported for %s, got (%q, %v)", tc.ver, got, err)
			}
		})
	}
}

// TestAgyRealBinaryCrossVersionGuardResume proves a Zone 1 guard recorded under
// one supported agy version resumes on the host binary (a different supported
// version is exercised whenever the recorded version differs), and that a guard
// recorded under an unsupported version (1.5.30, 1.5.33, 1.6.0, 1.6.2) is refused without
// launching agy. Resume across supported versions is safe only because the
// audited DDL and protobuf tree are identical (see SupportedAgyVersions).
func TestAgyRealBinaryCrossVersionGuardResume(t *testing.T) {
	clearAgyHostEnv(t)
	agyBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not found on PATH")
	}
	hostVer, err := DetectAndVerifyAgyVersion(context.Background(), agyBin)
	if err != nil {
		t.Fatalf("host agy not supported: %v", err)
	}

	var (
		mu       sync.Mutex
		reqCount int
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		reqCount++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"turn-ok"}}]}`+"\n\n")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer ts.Close()

	homeRoot := t.TempDir()
	st := openTestStore(t)
	adp, err := New(Config{Binary: agyBin, Store: st, HomeRootDir: homeRoot})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	const agentID = "agt-xver"
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: agentID, SessionID: "ses-xver", WorkDir: t.TempDir(),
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
	out1, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "t1", Prompt: "hello"}, nil)
	if err != nil || out1.Status != adapter.TaskCompleted || out1.NativeSessionID == "" {
		t.Fatalf("turn 1 failed: status=%s err=%v", out1.Status, err)
	}
	convID := out1.NativeSessionID
	setGuardVersion := func(v string) {
		t.Helper()
		g, ok, gerr := st.GetAgyConversationGuard(convID)
		if gerr != nil || !ok {
			t.Fatalf("get guard: ok=%v err=%v", ok, gerr)
		}
		g.AgyVersion = v
		if err := st.UpsertAgyConversationGuard(store.AgyConversationGuard{
			ConversationID: g.ConversationID, AgentID: g.AgentID, CustomAgentName: g.CustomAgentName,
			ToolWhitelistJSON: g.ToolWhitelistJSON, MainBlobSHA256: g.MainBlobSHA256, AgyVersion: v,
		}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}

	// Supported recorded versions (including a different one than the host)
	// resume successfully on the host binary in the same conversation.
	for i, rec := range SupportedAgyVersions {
		setGuardVersion(rec)
		out, rerr := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "resume-" + rec, Prompt: "again"}, nil)
		if rerr != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("[%d] guard recorded under supported %s must resume on host %s: status=%s err=%v", i, rec, hostVer, out.Status, rerr)
		}
		if out.NativeSessionID != convID {
			t.Fatalf("resume under recorded %s started a new conversation %q (want %q)", rec, out.NativeSessionID, convID)
		}
	}

	// Unsupported recorded versions are refused before agy is launched.
	for _, bad := range []string{"1.5.30", "1.5.33", "1.6.0", "1.6.2"} {
		setGuardVersion(bad)
		mu.Lock()
		before := reqCount
		mu.Unlock()
		_, rerr := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "bad-" + bad, Prompt: "nope"}, nil)
		if !errors.Is(rerr, ErrAgyVersionUnsupported) {
			t.Fatalf("guard recorded under %s must fail with ErrAgyVersionUnsupported, got %v", bad, rerr)
		}
		mu.Lock()
		after := reqCount
		mu.Unlock()
		if after != before {
			t.Fatalf("agy launched despite unsupported recorded version %s (gateway requests %d -> %d)", bad, before, after)
		}
	}
}

// TestAgyRealBinaryCrossBinaryResume runs a real conversation under one real
// agy binary and resumes the SAME conversation (same pinned id, same Zone 1
// guard, same conversation database) under a different real agy binary, in both
// directions. It needs two supported binaries: the host `agy` and a second one
// named by YOKE_TEST_AGY_OTHER; it is skipped when the second is not provided.
func TestAgyRealBinaryCrossBinaryResume(t *testing.T) {
	clearAgyHostEnv(t)
	hostBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not found on PATH")
	}
	otherBin := strings.TrimSpace(os.Getenv("YOKE_TEST_AGY_OTHER"))
	if otherBin == "" {
		t.Skip("set YOKE_TEST_AGY_OTHER to a second supported agy binary to run")
	}
	ctx0 := context.Background()
	hostVer, err := DetectAndVerifyAgyVersion(ctx0, hostBin)
	if err != nil {
		t.Fatalf("host agy not supported: %v", err)
	}
	otherVer, err := DetectAndVerifyAgyVersion(ctx0, otherBin)
	if err != nil {
		t.Fatalf("other agy not supported: %v", err)
	}
	if hostVer == otherVer {
		t.Skipf("both binaries report %s; need two different versions", hostVer)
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
	st := openTestStore(t)
	workDir := t.TempDir()
	newAdapter := func(bin string) *Adapter {
		t.Helper()
		adp, err := New(Config{Binary: bin, Store: st, HomeRootDir: homeRoot})
		if err != nil {
			t.Fatal(err)
		}
		return adp
	}
	ctx, cancel := context.WithTimeout(ctx0, 180*time.Second)
	defer cancel()
	startReq := adapter.StartOrWakeReq{
		AgentID: "agt-xbin", SessionID: "ses-xbin", WorkDir: workDir,
		Policy: adapter.PolicyProfile{
			Model: "gemini-2.5-pro",
			Env: map[string]string{
				"AGY_LLM_GATEWAY_URL":           ts.URL,
				"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
				"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
			},
		},
	}

	var convID string
	steps := []struct{ bin, ver string }{
		{otherBin, otherVer}, {hostBin, hostVer}, {otherBin, otherVer}, {hostBin, hostVer},
	}
	for i, step := range steps {
		adp := newAdapter(step.bin)
		stepAdp := adp
		req := startReq
		req.NativeSessionID = convID // empty on the first step: fresh conversation
		if _, err := adp.StartOrWake(ctx, req); err != nil {
			t.Fatalf("step %d (agy %s) StartOrWake: %v", i, step.ver, err)
		}
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-xbin", TaskID: "xbin-" + string(rune('a'+i)), Prompt: "again"}, nil)
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("step %d: agy %s turn failed: status=%s err=%v", i, step.ver, out.Status, err)
		}
		if i == 0 {
			convID = out.NativeSessionID
			if convID == "" {
				t.Fatal("first turn returned no conversation id")
			}
		} else if out.NativeSessionID != convID {
			t.Fatalf("step %d: agy %s resumed conversation %q, want %q (cross-version resume must keep the pinned conversation)", i, step.ver, out.NativeSessionID, convID)
		}
		g, ok, gerr := st.GetAgyConversationGuard(convID)
		if gerr != nil || !ok {
			t.Fatalf("step %d: guard missing: ok=%v err=%v", i, ok, gerr)
		}
		t.Logf("step %d: agy %s ran turn on conversation %s (guard recorded agy %s)", i, step.ver, convID, g.AgyVersion)
		// Release the per-agent session lease so the next binary can wake the agent.
		if err := stepAdp.Close(); err != nil {
			t.Fatalf("step %d: close adapter: %v", i, err)
		}
	}
}
