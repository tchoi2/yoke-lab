package agy

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
)

type agyGwSeen struct {
	Method string
	URI    string
	Header http.Header
}

// fakeAgyTLSGateway is a canned OpenAI-compatible (and genai) model gateway
// served over HTTPS with a test CA. It records every request it receives.
func fakeAgyTLSGateway(t *testing.T, reply string) (*httptest.Server, *x509.CertPool, func() []agyGwSeen) {
	t.Helper()
	var (
		mu   sync.Mutex
		seen []agyGwSeen
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, agyGwSeen{Method: r.Method, URI: r.URL.RequestURI(), Header: r.Header.Clone()})
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/v1beta/models"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"models":[{"name":"models/gemini-2.5-pro","supportedGenerationMethods":["generateContent"]}]}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gemini-2.5-pro","object":"model"}]}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":streamGenerateContent"):
			w.Header().Set("Content-Type", "text/event-stream")
			chunk, _ := json.Marshal(map[string]any{
				"candidates":    []any{map[string]any{"content": map[string]any{"role": "model", "parts": []any{map[string]any{"text": reply}}}, "finishReason": "STOP", "index": 0}},
				"usageMetadata": map[string]any{"promptTokenCount": 5, "candidatesTokenCount": 3, "totalTokenCount": 8},
			})
			_, _ = io.WriteString(w, "data: "+string(chunk)+"\r\n\r\n")
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/chat/completions"):
			var req struct {
				Stream bool `json:"stream"`
			}
			_ = json.Unmarshal(body, &req)
			w.Header().Set("Content-Type", "text/event-stream")
			delta, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": reply}}}})
			_, _ = io.WriteString(w, "data: "+string(delta)+"\n\n")
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool, func() []agyGwSeen {
		mu.Lock()
		defer mu.Unlock()
		return append([]agyGwSeen(nil), seen...)
	}
}

// runAgyJailProbe launches a shell probe inside the real I2 jail with the exact
// spec the adapter prepared for agy, and returns its combined output.
func runAgyJailProbe(t *testing.T, adp *Adapter, pj *preparedJail, script string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	devnull, _ := os.Open(os.DevNull)
	defer func() { _ = devnull.Close() }()
	spec := pj.spec
	spec.Stdin, spec.Stdout, spec.Stderr = devnull, w, w
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	h, err := adp.cfg.Sandbox.Launch(ctx, spec, []string{"/bin/sh", "-c", script})
	if err != nil {
		_ = r.Close()
		_ = w.Close()
		t.Fatalf("launch jail probe: %v", err)
	}
	var (
		buf     strings.Builder
		drained = make(chan struct{})
	)
	go func() {
		defer close(drained)
		b := make([]byte, 4096)
		for {
			n, rerr := r.Read(b)
			buf.Write(b[:n])
			if rerr != nil {
				return
			}
		}
	}()
	_, _ = h.Wait(ctx)
	_ = h.Terminate(context.Background())
	_ = w.Close()
	<-drained
	_ = r.Close()
	return buf.String()
}

func elideAgyEnv(out string) string {
	i := strings.Index(out, "ENVSTART")
	j := strings.Index(out, "ENVEND")
	if i < 0 || j < i {
		return out
	}
	return out[:i] + "[env section elided]\n" + out[j:]
}

// TestRealAgyLocalI2JailBrokerGatewayCredentialIsolation runs the real agy
// binary (1.6.1 or any allowlisted version) inside a real I2 bwrap jail against
// a fake HTTPS model gateway and proves, for both wire protocols:
//
//	(a) the gateway receives the Zone 1 [[providers]] key swapped in by the broker;
//	(b) neither the jail launch env nor any /proc/<pid>/environ inside the jail
//	    holds a real key (only AGY_LLM_GATEWAY_API_KEY=yoke-placeholder), even
//	    though the daemon still exports a stale real AGY_LLM_GATEWAY_API_KEY;
//	(c) wrong / empty / missing placeholders are denied with 403 and audited;
//	(d) CONNECT to the gateway host and to the vendor default hosts is refused;
//	(e) the in-jail agy binary supports --no-server (yoke passes it).
func TestRealAgyLocalI2JailBrokerGatewayCredentialIsolation(t *testing.T) {
	agyBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not on PATH; skipping real-binary local jail proof")
	}
	sb := bwrap.NewProvider()
	if pr := sb.Prerequisites(context.Background()); !pr.Supported {
		t.Skipf("host lacks Linux I2 bwrap prerequisites: %s", pr.Detail)
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not on PATH (needed by the in-jail probe)")
	}
	hostVer, err := DetectAndVerifyAgyVersion(context.Background(), agyBin)
	if err != nil {
		t.Fatalf("host agy not supported: %v", err)
	}
	t.Logf("host agy version %s", hostVer)

	for _, tc := range []struct {
		wire, kind, prefix, chatPath string
	}{
		{"openai", "openai", "/openai", "/openai/v1/chat/completions"},
		{"genai", "gemini", "", "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			realKey := "sk-zone1-REAL-agy-" + tc.wire + "-key-never-in-jail-0123456789"
			const staleKey = "stale-REAL-agy-env-key-never-in-jail-0123456789"
			wantReply := "hello from the agy broker gateway " + tc.wire
			// Clear any ambient gateway/CA env vars (e.g. from a developer shell
			// configured for an LLM gateway) before planting the test's own stale
			// daemon gateway key and URL; none of them may cross (the [[providers]]
			// key below is authoritative).
			clearAgyHostEnv(t)
			t.Setenv("AGY_LLM_GATEWAY_API_KEY", staleKey)
			t.Setenv("AGY_LLM_GATEWAY_URL", "http://127.0.0.1:9")

			srv, pool, seen := fakeAgyTLSGateway(t, wantReply)
			upstream := srv.URL + tc.prefix
			srvURL, _ := url.Parse(srv.URL)

			tmp := t.TempDir()
			homeDir := filepath.Join(tmp, "home")
			workDir := filepath.Join(tmp, "work")
			for _, d := range []string{homeDir, workDir} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			var lookups []string
			adp, err := New(Config{
				Binary:      agyBin,
				Store:       openTestStore(t),
				Sandbox:     sb,
				HomeRootDir: filepath.Join(tmp, "homes"),
				// Allow the vendor hosts on the operator allowlist: the gateway must
				// still strip them (and the upstream) from CONNECT.
				AllowDomains: []string{"127.0.0.1", "api.openai.com", "generativelanguage.googleapis.com"},
				GatewayCredential: func(up, kind string) (string, string, bool) {
					lookups = append(lookups, kind)
					if strings.TrimSuffix(up, "/") == upstream && kind == tc.kind {
						return realKey, "gw", true
					}
					return "", "", false
				},
				GatewayRootCAs: pool,
				// The fake gateway is loopback: explicit opt-in to inject the real key there.
				GatewayAllowInsecureCredential: true,
			})
			if err != nil {
				t.Fatalf("agy.New: %v", err)
			}
			defer func() { _ = adp.Close() }()

			policyEnv := map[string]string{
				"HOME":                          homeDir,
				SpecProviderBaseURLEnv:          upstream,
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL": tc.wire,
				"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
			}

			// ---- (b), (c), (d), (e): in-jail probe with the exact env the adapter builds ----
			pj, err := adp.prepareJailedLaunch(workDir, "{}", nil, policyEnv, nil, "agt_probe", "tok_probe", false)
			if err != nil {
				t.Fatalf("prepareJailedLaunch: %v", err)
			}
			defer pj.cleanup()
			for k, v := range pj.spec.Env {
				if strings.Contains(v, realKey) || strings.Contains(v, staleKey) {
					t.Fatalf("jail launch env %s contains a real key", k)
				}
			}
			if got := pj.spec.Env["AGY_LLM_GATEWAY_API_KEY"]; got != adapter.RemotePlaceholderAPIKey {
				t.Fatalf("jail AGY_LLM_GATEWAY_API_KEY = %q, want placeholder", got)
			}
			if got, want := pj.spec.Env["AGY_LLM_GATEWAY_URL"], "http://127.0.0.1:18080"+tc.prefix; got != want {
				t.Fatalf("jail AGY_LLM_GATEWAY_URL = %q, want %q", got, want)
			}

			b := "http://127.0.0.1:18080"
			curl := func(name, method, hdr string) string {
				h := ""
				if hdr != "" {
					h = "-H '" + hdr + "' "
				}
				return `echo "` + name + `=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X ` + method + ` ` + h + `-H 'Content-Type: application/json' -d '{}' '` + b + tc.chatPath + `')"`
			}
			probe := strings.Join([]string{
				`echo "ENVSTART"`,
				`for f in /proc/[0-9]*/environ; do tr '\0' '\n' < "$f" 2>/dev/null; done`,
				`echo "ENVEND"`,
				curl("WRONG", "POST", "Authorization: Bearer sk-wrong-0123456789"),
				curl("EMPTY", "POST", "Authorization: Bearer "),
				curl("MISSING", "POST", ""),
				curl("XAPIKEY", "POST", "x-api-key: "+adapter.RemotePlaceholderAPIKey),
				`echo "WRONGPROXY=$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer sk-wrong-0123456789' -d '{}' http://broker.yoke.internal:18080` + tc.chatPath + `)"`,
				`echo "TRACE=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X TRACE -H "Authorization: Bearer $AGY_LLM_GATEWAY_API_KEY" ` + b + tc.prefix + `/v1/models)"`,
				`echo "OUTPREFIX=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AGY_LLM_GATEWAY_API_KEY" -d '{}' ` + b + `/admin/v1/chat/completions)"`,
				`echo "CONNECT_GW=$(curl -s -o /dev/null -p -x http://broker.yoke.internal:18080 -w '%{http_connect}' https://` + srvURL.Host + `/ 2>/dev/null)"`,
				`echo "CONNECT_OPENAI=$(curl -s -o /dev/null -p -x http://broker.yoke.internal:18080 -w '%{http_connect}' https://api.openai.com/ 2>/dev/null)"`,
				`echo "CONNECT_GENAI=$(curl -s -o /dev/null -p -x http://broker.yoke.internal:18080 -w '%{http_connect}' https://generativelanguage.googleapis.com/ 2>/dev/null)"`,
				curl("GOOD", "POST", "Authorization: Bearer $AGY_LLM_GATEWAY_API_KEY"),
				`if ` + agyBin + ` --help 2>&1 | grep -q -- '--no-server'; then echo "NOSERVER=present"; else echo "NOSERVER=absent"; fi`,
				`echo "AGYVER=$(` + agyBin + ` --version 2>&1 | head -1)"`,
			}, "\n")
			// The GOOD line uses the in-jail env value, so the double quotes must expand it.
			probe = strings.ReplaceAll(probe, `-H 'Authorization: Bearer $AGY_LLM_GATEWAY_API_KEY'`, `-H "Authorization: Bearer $AGY_LLM_GATEWAY_API_KEY"`)
			out := runAgyJailProbe(t, adp, pj, probe)
			t.Logf("jail probe output (env section elided):\n%s", elideAgyEnv(out))

			envSection := out
			if i := strings.Index(out, "ENVSTART"); i >= 0 {
				envSection = out[i:]
			}
			if j := strings.Index(envSection, "ENVEND"); j >= 0 {
				envSection = envSection[:j]
			}
			if !strings.Contains(envSection, "AGY_LLM_GATEWAY_API_KEY="+adapter.RemotePlaceholderAPIKey) {
				t.Fatalf("in-jail /proc/*/environ lacks the placeholder; probe may not have run:\n%s", elideAgyEnv(out))
			}
			if strings.Contains(out, realKey) || strings.Contains(out, staleKey) {
				t.Fatalf("a real key is visible inside the jail (env or probe output)")
			}
			if strings.Contains(envSection, SpecProviderBaseURLEnv+"=") || strings.Contains(envSection, srvURL.Host) {
				t.Fatalf("the real upstream leaked into the jail env")
			}
			for _, want := range []string{
				"WRONG=403", "EMPTY=403", "MISSING=403", "XAPIKEY=403", "WRONGPROXY=403", "TRACE=403", "OUTPREFIX=403",
				"CONNECT_GW=403", "CONNECT_OPENAI=403", "CONNECT_GENAI=403", "GOOD=200", "NOSERVER=present", "AGYVER=" + hostVer,
			} {
				if !strings.Contains(out, want) {
					t.Fatalf("probe output missing %q:\n%s", want, elideAgyEnv(out))
				}
			}
			denied := 0
			for _, e := range pj.egressBroker.AuditLog() {
				if e.Route == "gateway" && !e.Allowed {
					denied++
					if strings.Contains(e.Reason+e.Target, realKey) || strings.Contains(e.Reason+e.Target, "sk-wrong") {
						t.Fatalf("audit entry leaks a credential: %+v", e)
					}
				}
			}
			if denied < 7 {
				t.Fatalf("gateway denials audited = %d, want >= 7", denied)
			}
			reqs := seen()
			if len(reqs) != 1 || reqs[0].Header.Get("Authorization") != "Bearer "+realKey {
				t.Fatalf("gateway saw %d requests (want exactly 1 swapped probe request)", len(reqs))
			}
			pj.cleanup()

			// ---- (a): real agy turn through the broker gateway ----
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			agent := "agt-real-gw-" + tc.wire
			if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
				AgentID: agent, SessionID: "ses-real-gw-" + tc.wire, WorkDir: workDir,
				Policy: adapter.PolicyProfile{Model: "gemini-2.5-pro", Env: policyEnv},
			}); err != nil {
				t.Fatalf("StartOrWake(real agy in I2 jail): %v", err)
			}
			outcome, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agent, TaskID: "tsk-real-gw", Prompt: "Reply with a short greeting."}, nil)
			if err != nil || outcome.Status != adapter.TaskCompleted || !strings.Contains(outcome.Report, wantReply) {
				t.Fatalf("outcome = %q report=%q err=%v/%q, want completed with %q", outcome.Status, outcome.Report, err, outcome.Error, wantReply)
			}
			var turnReqs []agyGwSeen
			for _, r := range seen()[1:] {
				turnReqs = append(turnReqs, r)
			}
			sawChat := false
			for _, r := range turnReqs {
				if got := r.Header.Get("Authorization"); got != "Bearer "+realKey {
					t.Fatalf("real agy request %s %s reached the gateway without the swapped Zone 1 key", r.Method, r.URI)
				}
				for k, vs := range r.Header {
					for _, v := range vs {
						if strings.Contains(v, adapter.RemotePlaceholderAPIKey) || strings.Contains(v, staleKey) {
							t.Fatalf("placeholder or stale env key reached the upstream in header %s", k)
						}
					}
				}
				if r.Method == http.MethodPost && strings.SplitN(r.URI, "?", 2)[0] == strings.SplitN(tc.chatPath, "?", 2)[0] {
					sawChat = true
				}
				t.Logf("real agy -> gateway: %s %s (Authorization: Bearer <zone1 key>)", r.Method, r.URI)
			}
			if !sawChat {
				t.Fatalf("fake gateway received no %s from real agy: %+v", tc.chatPath, turnReqs)
			}
			for _, k := range lookups {
				if k != tc.kind {
					t.Fatalf("credential lookup used kind %q, want %q", k, tc.kind)
				}
			}
		})
	}
}
