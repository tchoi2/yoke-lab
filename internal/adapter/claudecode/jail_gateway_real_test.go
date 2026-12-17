package claudecode

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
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
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/store"
)

func TestMain(m *testing.M) {
	bwrap.MaybeRunJailExec()
	os.Exit(m.Run())
}

type gwSeen struct {
	Method string
	Path   string
	Header http.Header
}

// fakeAnthropicTLSGateway is a canned Anthropic SSE gateway served over HTTPS.
func fakeAnthropicTLSGateway(t *testing.T, reply string) (*httptest.Server, *x509.CertPool, func() []gwSeen) {
	t.Helper()
	var (
		mu   sync.Mutex
		seen []gwSeen
	)
	sse := func(w http.ResponseWriter, event string, payload any) {
		b, _ := json.Marshal(payload)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen = append(seen, gwSeen{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone()})
		mu.Unlock()
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/messages") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			sse(w, "message_start", map[string]any{"type": "message_start", "message": map[string]any{
				"id": "msg_fake_01", "type": "message", "role": "assistant", "content": []any{},
				"model": "claude-sonnet-4-6", "stop_reason": nil, "stop_sequence": nil,
				"usage": map[string]any{"input_tokens": 12, "output_tokens": 1},
			}})
			sse(w, "content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
			sse(w, "content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": reply}})
			sse(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
			sse(w, "message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil}, "usage": map[string]any{"output_tokens": 6}})
			sse(w, "message_stop", map[string]any{"type": "message_stop"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool, func() []gwSeen {
		mu.Lock()
		defer mu.Unlock()
		return append([]gwSeen(nil), seen...)
	}
}

// runJailProbe launches a shell probe inside the real I2 jail with the exact spec
// the adapter prepared for claude, and returns its stdout.
func runJailProbe(t *testing.T, adp *Adapter, pj *preparedJail, script string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	devnull, _ := os.Open(os.DevNull)
	defer func() { _ = devnull.Close() }()
	spec := pj.spec
	spec.Stdin = devnull
	spec.Stdout = w
	spec.Stderr = w
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	h, err := adp.cfg.Sandbox.Launch(ctx, spec, []string{"/bin/sh", "-c", script})
	if err != nil {
		_ = r.Close()
		_ = w.Close()
		t.Fatalf("launch jail probe: %v", err)
	}
	_ = w.Close()
	out, _ := io.ReadAll(r)
	_ = r.Close()
	_, _ = h.Wait(ctx)
	_ = h.Terminate(context.Background())
	return string(out)
}

// TestRealClaudeLocalI2JailBrokerGatewayCredentialIsolation runs the real `claude`
// binary inside a real I2 bwrap jail against a fake HTTPS gateway and proves:
//
//	(a) the gateway receives the Zone 1 credential swapped in by the broker;
//	(b) neither the jail launch env nor any /proc/<pid>/environ inside the jail
//	    contains the real key (only the placeholder);
//	(c) wrong / empty / missing keys sent to the gateway route are denied and audited;
//	(d) CONNECT to the gateway host is refused.
func TestRealClaudeLocalI2JailBrokerGatewayCredentialIsolation(t *testing.T) {
	claudeBin, err := exec.LookPath("claude")
	if err != nil {
		t.Skip("claude binary not on PATH; skipping real-binary local jail proof")
	}
	sb := bwrap.NewProvider()
	if pr := sb.Prerequisites(context.Background()); !pr.Supported {
		t.Skipf("host lacks Linux I2 bwrap prerequisites: %s", pr.Detail)
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not on PATH (needed by the in-jail probe)")
	}

	const realKey = "sk-ant-zone1-REAL-key-never-in-jail-0123456789"
	const wantReply = "hello from the broker gateway"
	// The daemon environment carries the real key and a token; neither may cross.
	t.Setenv("ANTHROPIC_API_KEY", realKey)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "oauth-"+realKey)
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "auth-"+realKey)
	t.Setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9") // must be overridden by the spec URL

	srv, pool, seen := fakeAnthropicTLSGateway(t, wantReply)

	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	workDir := filepath.Join(tmp, "work")
	for _, d := range []string{homeDir, workDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	adp, err := New(Config{
		Binary:                 claudeBin,
		Store:                  ds,
		Sandbox:                sb,
		LeaseTTL:               10 * time.Second,
		InterruptEscalateAfter: 2 * time.Second,
		SleepTimeout:           5 * time.Second,
		AllowDomains:           []string{"api.anthropic.com", "127.0.0.1"},
		GatewayCredential:      func(string) string { return realKey },
		GatewayRootCAs:         pool,
		// The fake gateway is loopback: explicit opt-in to inject the real key there.
		GatewayAllowInsecureCredential: true,
	})
	if err != nil {
		t.Fatalf("claudecode.New: %v", err)
	}

	policyEnv := map[string]string{
		"HOME":                 homeDir,
		SpecProviderBaseURLEnv: srv.URL,
	}

	// ---- (b), (c), (d): in-jail probe with the exact env the adapter builds ----
	pj, err := adp.prepareJailedLaunch(workDir, "{}", policyEnv, nil, "agt_probe", "tok_probe")
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	defer pj.cleanup()
	for k, v := range pj.spec.Env {
		if strings.Contains(v, realKey) {
			t.Fatalf("jail launch env %s contains the real key", k)
		}
	}
	if pj.spec.Env["ANTHROPIC_API_KEY"] != adapter.RemotePlaceholderAPIKey {
		t.Fatalf("jail ANTHROPIC_API_KEY = %q, want placeholder", pj.spec.Env["ANTHROPIC_API_KEY"])
	}

	probe := strings.Join([]string{
		`echo "ENVSTART"`,
		`for f in /proc/[0-9]*/environ; do tr '\0' '\n' < "$f" 2>/dev/null; done`,
		`echo "ENVEND"`,
		`B=http://broker.yoke.internal:18080`,
		`echo "WRONG=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H 'x-api-key: sk-ant-wrong' -d '{}' $B/v1/messages)"`,
		`echo "EMPTY=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H 'x-api-key:;' -d '{}' $B/v1/messages)"`,
		`echo "MISSING=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -d '{}' $B/v1/messages)"`,
		`echo "WRONGPROXY=$(curl -s -o /dev/null -w '%{http_code}' -H 'x-api-key: sk-ant-wrong' -d '{}' $B/v1/messages)"`,
		`echo "CONNECT_GW=$(curl -s -o /dev/null -p -x $B -w '%{http_connect}' ` + srv.URL + `/ 2>/dev/null)"`,
		`echo "CONNECT_ANTHROPIC=$(curl -s -o /dev/null -p -x $B -w '%{http_connect}' https://api.anthropic.com/ 2>/dev/null)"`,
		`echo "GOOD=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H "x-api-key: $ANTHROPIC_API_KEY" -d '{}' $B/v1/messages)"`,
	}, "\n")
	out := runJailProbe(t, adp, pj, probe)
	t.Logf("jail probe output (env section elided):\n%s", elideEnv(out))

	envSection := out
	if i := strings.Index(out, "ENVSTART"); i >= 0 {
		envSection = out[i:]
	}
	if j := strings.Index(envSection, "ENVEND"); j >= 0 {
		envSection = envSection[:j]
	}
	if !strings.Contains(envSection, "ANTHROPIC_API_KEY="+adapter.RemotePlaceholderAPIKey) {
		t.Fatalf("in-jail /proc/*/environ lacks ANTHROPIC_API_KEY=placeholder; probe may not have run:\n%s", elideEnv(out))
	}
	if strings.Contains(out, realKey) {
		t.Fatalf("real key visible inside the jail (env or probe output)")
	}
	for _, name := range []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN"} {
		if strings.Contains(envSection, name+"=") {
			t.Fatalf("%s present in jail /proc/*/environ", name)
		}
	}
	for _, want := range []string{"WRONG=403", "EMPTY=403", "MISSING=403", "WRONGPROXY=403", "CONNECT_GW=403", "CONNECT_ANTHROPIC=403", "GOOD=200"} {
		if !strings.Contains(out, want) {
			t.Fatalf("probe output missing %q:\n%s", want, elideEnv(out))
		}
	}
	denied := 0
	for _, e := range pj.egressBroker.AuditLog() {
		if e.Route == "gateway" && !e.Allowed {
			denied++
			if strings.Contains(e.Reason+e.Target, realKey) || strings.Contains(e.Reason+e.Target, "sk-ant-wrong") {
				t.Fatalf("audit entry leaks a credential: %+v", e)
			}
		}
	}
	if denied < 4 {
		t.Fatalf("gateway denials audited = %d, want >= 4 (wrong, empty, missing, wrong via proxy)", denied)
	}
	// Probe GOOD swapped to the real key; denied callers never reached the gateway.
	reqs := seen()
	if len(reqs) != 1 || reqs[0].Header.Get("X-Api-Key") != realKey {
		t.Fatalf("gateway saw %d requests (want exactly 1 swapped probe request): %+v", len(reqs), reqs)
	}
	pj.cleanup()

	// ---- (a): real claude turn through the broker gateway ----
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const agent = "agt_real_gw"
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   agent,
		SessionID: "ses_real_gw",
		WorkDir:   workDir,
		WakeMode:  adapter.WakeModeFresh,
		Policy: adapter.PolicyProfile{
			Model:          "claude-sonnet-4-6",
			PermissionMode: "bypassPermissions",
			ReportCapBytes: 4096,
			Env:            policyEnv,
		},
	}); err != nil {
		t.Fatalf("StartOrWake(real claude in I2 jail): %v", err)
	}
	t.Cleanup(func() {
		c, cc := context.WithTimeout(context.Background(), 5*time.Second)
		defer cc()
		_ = adp.Sleep(c, agent)
	})
	outcome, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agent, TaskID: "tsk_real_gw_1", SessionID: "ses_real_gw", Prompt: "Reply with a short greeting.",
	}, adapter.CallbackSink{})
	if err != nil {
		t.Fatalf("RunTask: %v", err)
	}
	if outcome.Status != adapter.TaskCompleted || !strings.Contains(outcome.Report, wantReply) {
		t.Fatalf("outcome = %q report=%q err=%q, want completed with %q", outcome.Status, outcome.Report, outcome.Error, wantReply)
	}
	var msg *gwSeen
	for _, r := range seen()[1:] {
		r := r
		if r.Method == http.MethodPost && strings.HasPrefix(r.Path, "/v1/messages") {
			msg = &r
			break
		}
	}
	if msg == nil {
		t.Fatalf("fake gateway received no POST /v1/messages from real claude: %+v", seen())
	}
	if got := msg.Header.Get("X-Api-Key"); got != realKey {
		t.Fatalf("gateway x-api-key from real claude = %q, want the Zone 1 credential", redactForLog(got, realKey))
	}
	if got := msg.Header.Get("Authorization"); strings.Contains(got, adapter.RemotePlaceholderAPIKey) {
		t.Fatalf("placeholder leaked upstream via Authorization")
	}
	for _, r := range seen() {
		for k, vs := range r.Header {
			for _, v := range vs {
				if strings.Contains(v, adapter.RemotePlaceholderAPIKey) {
					t.Fatalf("placeholder reached the upstream in header %s", k)
				}
			}
		}
	}
}

func redactForLog(got, real string) string {
	if got == real {
		return "<real>"
	}
	return got
}

func elideEnv(out string) string {
	i := strings.Index(out, "ENVSTART")
	j := strings.Index(out, "ENVEND")
	if i < 0 || j < i {
		return out
	}
	return out[:i] + "[env section elided]\n" + out[j:]
}
