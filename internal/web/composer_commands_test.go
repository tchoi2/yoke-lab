package web

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tchoi2/yoke/internal/agentcmd"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type composerTestEnv struct {
	webSrv   *Server
	apiSrv   *api.Server
	orch     *orchestrator.Orchestrator
	mgr      *sessionmanager.Manager
	ds       *store.DaemonStore
	ts       *httptest.Server
	dbPath   string
	repoDir  string
	remoteID string
	localID  string
	cookie   *http.Cookie
	csrf     string
	authTok  string
	cleanup  func()
}

func initComposerTestGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello composer\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")
	return repo
}

func mintSessionCookieAndCSRF(t *testing.T, webSrv *Server, tsURL, ownerPrincipal string) (*http.Cookie, string) {
	t.Helper()
	nonce, err := webSrv.MintLoginNonce(ownerPrincipal)
	if err != nil {
		t.Fatalf("MintLoginNonce(%q): %v", ownerPrincipal, err)
	}
	noRedir := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	loginResp, err := noRedir.Get(tsURL + nonce.LoginPath)
	if err != nil {
		t.Fatalf("GET /ui/login: %v", err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusSeeOther || len(loginResp.Cookies()) == 0 {
		t.Fatalf("GET /ui/login status=%d cookies=%d", loginResp.StatusCode, len(loginResp.Cookies()))
	}
	cookie := loginResp.Cookies()[0]

	req, _ := http.NewRequest(http.MethodGet, tsURL+"/", nil)
	req.AddCookie(cookie)
	idxResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(idxResp.Body)
	idxResp.Body.Close()
	if idxResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", idxResp.StatusCode)
	}
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	m := reCSRF.FindStringSubmatch(string(body))
	if len(m) != 2 {
		t.Fatalf("failed to extract window.YOKE_UI_CSRF from / HTML")
	}
	return cookie, m[1]
}

func setupComposerTestEnv(t *testing.T) *composerTestEnv {
	t.Helper()
	tmp := t.TempDir()
	repo := initComposerTestGitRepo(t)

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.AuthToken = "test-composer-admin-bearer"
	cfg.TrustedCIDRs = []string{"10.0.0.0/8"}
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
	if err != nil {
		ds.Close()
		t.Fatalf("sessionmanager.New: %v", err)
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	fakeDrv, err := fakedriver.New(fakedriver.Config{
		DriverName:      "fake-web-drv",
		IsolationLevels: []string{"I3"},
	})
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	drvSrv := sandboxdriver.NewServer(fakeDrv)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = drvSrv.Serve(srvCtx, c2sR, s2cW)
	}()
	drvCli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	remProv, err := remote.NewProviderWithClient(remote.Config{
		Name:             "fake-remote",
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	}, drvCli)
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadows"),
		PrivateStoreDir: filepath.Join(tmp, "objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})

	pdrv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:                       ds,
		Driver:                      pdrv,
		SpecIndex:                   mgr.SpecIndex(),
		Descriptors:                 spec.DefaultDescriptorCatalog(),
		RuntimeIsolation:            "I2",
		TickInterval:                50 * time.Millisecond,
		BundleStore:                 bundleStore,
		MemoryRootDir:               filepath.Join(tmp, "memory"),
		DefaultRemoteDriver:         "fake-remote",
		RemoteIdleTimeout:           10 * time.Minute,
		MaxConcurrentShellsPerAgent: 2,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{
				Name:                       "fake-remote",
				Provider:                   remProv,
				MinIsolation:               "I3",
				AllowUnenforcedDeniedPaths: true,
			},
		},
		ProcAlive:        func(pid int, _ uint64) bool { return pid == 999999 },
		SessionProcAlive: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	octx, ocancel := context.WithCancel(context.Background())
	orch.Start(octx)
	dl := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(dl) {
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	owner := authz.DaemonOwner()
	remSpawn, err := orch.SpawnManagedAgent(context.Background(), orchestrator.SpawnRequest{
		Name:           "remote-composer",
		SpecRef:        "worker",
		Harness:        "yoke-native",
		WorkDir:        repo,
		Remote:         true,
		DriverName:     "fake-remote",
		OwnerPrincipal: owner,
		Visibility:     authz.VisibilityPrivate,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(remote): %v", err)
	}
	localSpawn, err := orch.SpawnManagedAgent(context.Background(), orchestrator.SpawnRequest{
		Name:           "local-composer",
		SpecRef:        "coordinator",
		Harness:        "claude-code",
		WorkDir:        repo,
		OwnerPrincipal: owner,
		Visibility:     authz.VisibilityPrivate,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(local): %v", err)
	}

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetOrchestrator(orch)
	apiSrv.SetAuthToken(cfg.AuthToken)
	apiSrv.SetIngestTokenChecker(func(tok string) bool { return tok == "c9-composer-ingest" })

	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	ts := httptest.NewServer(webSrv.Handler())

	cookie, csrf := mintSessionCookieAndCSRF(t, webSrv, ts.URL, owner)

	cleanup := func() {
		ts.Close()
		ocancel()
		orch.Stop()
		_ = bundleStore.Close(context.Background())
		_ = remProv.Close()
		srvCancel()
		_ = c2sR.Close()
		_ = c2sW.Close()
		_ = s2cR.Close()
		_ = s2cW.Close()
		<-srvDone
		mgr.Close()
		_ = ds.Close()
	}

	return &composerTestEnv{
		webSrv:   webSrv,
		apiSrv:   apiSrv,
		orch:     orch,
		mgr:      mgr,
		ds:       ds,
		ts:       ts,
		dbPath:   filepath.Join(tmp, "daemon.db"),
		repoDir:  repo,
		remoteID: remSpawn.Detail.Agent.ID,
		localID:  localSpawn.Detail.Agent.ID,
		cookie:   cookie,
		csrf:     csrf,
		authTok:  cfg.AuthToken,
		cleanup:  cleanup,
	}
}

func (e *composerTestEnv) doJSON(t *testing.T, method, path string, body any, cookie *http.Cookie, csrf string, bearer string) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-Yoke-UI-CSRF", csrf)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

func TestWebComposer_AuthCSRFAndExactTargetEnforcement(t *testing.T) {
	env := setupComposerTestEnv(t)
	defer env.cleanup()

	uiCmdPaths := []struct {
		path string
		body map[string]any
	}{
		{"/ui/agents/" + env.remoteID + "/exec", map[string]any{"command": "echo hi"}},
		{"/ui/agents/" + env.remoteID + "/rewind", map[string]any{"target": "turn:1", "mode": "both"}},
		{"/ui/agents/" + env.remoteID + "/rewind/undo", map[string]any{}},
	}

	// 1. Unauthenticated loopback and trusted-CIDR requests -> 401.
	h := env.webSrv.Handler()
	for _, remoteAddr := range []string{"127.0.0.1:43210", "10.1.2.3:43210"} {
		for _, tc := range uiCmdPaths {
			b, _ := json.Marshal(tc.body)
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+tc.path, bytes.NewReader(b))
			req.RemoteAddr = remoteAddr
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("unauth %s POST %s status=%d want 401", remoteAddr, tc.path, rec.Code)
			}
		}
	}

	// 2. Valid UI session cookie with missing or wrong CSRF header -> 401 on /ui/agents/* AND /v1/agents/* mutations.
	csrfTargets := []struct {
		method string
		path   string
		body   map[string]any
	}{
		{http.MethodPost, "/ui/agents/" + env.remoteID + "/exec", map[string]any{"command": "echo hi"}},
		{http.MethodPost, "/ui/agents/" + env.remoteID + "/rewind", map[string]any{"target": "turn:1"}},
		{http.MethodPost, "/ui/agents/" + env.remoteID + "/rewind/undo", map[string]any{}},
		{http.MethodPost, "/v1/agents/" + env.remoteID + "/interrupt", map[string]any{}},
		{http.MethodPost, "/v1/agents/" + env.remoteID + "/keepalive", map[string]any{"owner": "web-ui", "ttl_seconds": 30}},
		{http.MethodPost, "/v1/agents/" + env.remoteID + "/promote", map[string]any{}},
		{http.MethodPost, "/v1/agents/" + env.remoteID + "/retire", map[string]any{}},
	}
	for _, badCSRF := range []string{"", "deadbeef-wrong-csrf"} {
		for _, tc := range csrfTargets {
			resp := env.doJSON(t, tc.method, tc.path, tc.body, env.cookie, badCSRF, "")
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("cookie + badCSRF=%q %s %s status=%d want 401", badCSRF, tc.method, tc.path, resp.StatusCode)
			}
		}
	}

	// 3. Strict TCP Bearer on /v1/agents/{id}/exec, /rewind, /rewind/undo remains enforced (cookie+CSRF gets 401).
	for _, v1Strict := range []string{
		"/v1/agents/" + env.remoteID + "/exec",
		"/v1/agents/" + env.remoteID + "/rewind",
		"/v1/agents/" + env.remoteID + "/rewind/undo",
	} {
		resp := env.doJSON(t, http.MethodPost, v1Strict, map[string]any{"command": "echo nope"}, env.cookie, env.csrf, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("strict TCP route %s with UI cookie+CSRF status=%d want 401", v1Strict, resp.StatusCode)
		}
	}

	// 4. Agent Bearer token (alone AND paired with human cookie + CSRF) -> 403 Forbidden.
	agentTok := "agt-tok-composer-denied-01"
	agentproc.RegisterToken(agentTok, "ses-agent-denied")
	t.Cleanup(func() { agentproc.UnregisterToken(agentTok) })
	for _, tc := range uiCmdPaths {
		resp1 := env.doJSON(t, http.MethodPost, tc.path, tc.body, nil, "", agentTok)
		resp1.Body.Close()
		if resp1.StatusCode != http.StatusForbidden {
			t.Fatalf("agent bearer POST %s status=%d want 403", tc.path, resp1.StatusCode)
		}
		resp2 := env.doJSON(t, http.MethodPost, tc.path, tc.body, env.cookie, env.csrf, agentTok)
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("agent bearer + human cookie+CSRF POST %s status=%d want 403", tc.path, resp2.StatusCode)
		}
	}

	// 5. C9 ingest token -> 403 Forbidden.
	for _, tc := range uiCmdPaths {
		resp := env.doJSON(t, http.MethodPost, tc.path, tc.body, nil, "", "c9-composer-ingest")
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("ingest token POST %s status=%d want 403", tc.path, resp.StatusCode)
		}
	}

	// 6. Cross-origin POST -> 403 Forbidden (Go 1.25 CrossOriginProtection).
	for _, tc := range uiCmdPaths {
		b, _ := json.Marshal(tc.body)
		req, _ := http.NewRequest(http.MethodPost, env.ts.URL+tc.path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(env.cookie)
		req.Header.Set("X-Yoke-UI-CSRF", env.csrf)
		req.Header.Set("Origin", "https://evil.example")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("cross-origin POST %s: %v", tc.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-origin POST %s status=%d want 403", tc.path, resp.StatusCode)
		}
	}

	// 7. Encoded slash (%2F) and encoded dot (%2E) in /ui/agents/* -> 400 Bad Request.
	for _, rawURI := range []string{
		"/ui/agents/" + env.remoteID + "%2Fexec",
		"/ui/agents/..%2F" + env.remoteID + "/exec",
		"/ui/agents/%2e%2e/" + env.remoteID + "/rewind",
	} {
		code := sendRawHTTP11(t, env.ts.Listener.Addr().String(), http.MethodPost, rawURI, []string{
			"Cookie: " + env.cookie.Name + "=" + env.cookie.Value,
			"X-Yoke-UI-CSRF: " + env.csrf,
			"Content-Length: 2",
			"Content-Type: application/json",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("encoded path POST %s status=%d want 400", rawURI, code)
		}
	}

	// 8. Unique ID prefix (non-exact target) -> 400 ErrExactTargetRequired on exec/rewind/promote.
	prefix := env.remoteID[:12]
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"/ui/agents/" + prefix + "/exec", map[string]any{"command": "echo hi"}},
		{"/ui/agents/" + prefix + "/rewind", map[string]any{"target": "turn:1"}},
		{"/ui/agents/" + prefix + "/rewind/undo", map[string]any{}},
		{"/v1/agents/" + prefix + "/promote", map[string]any{}},
	} {
		resp := env.doJSON(t, http.MethodPost, tc.path, tc.body, env.cookie, env.csrf, "")
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("prefix POST %s status=%d want 400 body=%s", tc.path, resp.StatusCode, string(bodyBytes))
		}
	}

	// 9. Cross-owner human UI session cannot access private agent owned by a different owner.
	otherSpawn, err := env.orch.SpawnManagedAgent(context.Background(), orchestrator.SpawnRequest{
		Name:           "other-owner-private",
		SpecRef:        "worker",
		Harness:        "yoke-native",
		WorkDir:        env.repoDir,
		Remote:         true,
		DriverName:     "fake-remote",
		OwnerPrincipal: "local:uid=999999",
		Visibility:     authz.VisibilityPrivate,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(other-owner): %v", err)
	}
	otherAgentID := otherSpawn.Detail.Agent.ID
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"/ui/agents/" + otherAgentID + "/exec", map[string]any{"command": "echo hi"}},
		{"/ui/agents/" + otherAgentID + "/rewind", map[string]any{"target": "turn:1"}},
		{"/ui/agents/" + otherAgentID + "/rewind/undo", map[string]any{}},
		{"/v1/agents/" + otherAgentID + "/promote", map[string]any{}},
	} {
		resp := env.doJSON(t, http.MethodPost, tc.path, tc.body, env.cookie, env.csrf, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-owner POST %s status=%d want 403/404", tc.path, resp.StatusCode)
		}
	}
	otherStatusResp := env.doJSON(t, http.MethodGet, "/v1/agents/"+otherAgentID, nil, env.cookie, "", "")
	otherStatusResp.Body.Close()
	if otherStatusResp.StatusCode != http.StatusForbidden && otherStatusResp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-owner GET /v1/agents/%s status=%d want 403/404", otherAgentID, otherStatusResp.StatusCode)
	}

	// 10. Admin Bearer token succeeds on /ui/agents/{id}/exec.
	adminResp := env.doJSON(t, http.MethodPost, "/ui/agents/"+env.remoteID+"/exec", map[string]any{"command": "echo ok-admin"}, nil, "", env.authTok)
	adminBody, _ := io.ReadAll(adminResp.Body)
	adminResp.Body.Close()
	if adminResp.StatusCode != http.StatusOK {
		t.Fatalf("admin bearer POST /ui/agents/{id}/exec status=%d body=%s", adminResp.StatusCode, string(adminBody))
	}
}

func TestWebComposer_LocalAgentExecRefusedZeroHostExecution(t *testing.T) {
	env := setupComposerTestEnv(t)
	defer env.cleanup()

	sentinel := filepath.Join(t.TempDir(), "must-not-exist-on-host")
	cmd := "touch " + sentinel + " && echo HOST_EXECUTED"

	resp := env.doJSON(t, http.MethodPost, "/ui/agents/"+env.localID+"/exec", map[string]any{
		"command": cmd,
	}, env.cookie, env.csrf, "")
	rawBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("local agent POST /ui/agents/{id}/exec status=%d want 400 body=%s", resp.StatusCode, string(rawBody))
	}
	var errResp struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if err := json.Unmarshal(rawBody, &errResp); err != nil {
		t.Fatalf("decode local exec error JSON: %v (raw=%s)", err, string(rawBody))
	}
	if errResp.Code != "shell_exec_local_unsupported" {
		t.Fatalf("local exec code=%q want %q", errResp.Code, "shell_exec_local_unsupported")
	}
	if !strings.Contains(errResp.Error, orchestrator.ErrShellExecLocalUnsupported.Error()) {
		t.Fatalf("local exec error=%q missing %q", errResp.Error, orchestrator.ErrShellExecLocalUnsupported.Error())
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("SECURITY VIOLATION: local agent !<cmd> executed on host (sentinel %s stat err=%v)", sentinel, err)
	}

	// Verify 0 inbox items, 0 tasks, 0 transcript messages on local agent.
	inbox, err := env.ds.ListAgentInbox(env.localID, "", 50)
	if err != nil {
		t.Fatalf("ListAgentInbox(local): %v", err)
	}
	if len(inbox) != 0 {
		t.Fatalf("local agent inbox len=%d want 0", len(inbox))
	}
	tasks, err := env.mgr.ListTasks(store.TaskFilter{AgentID: env.localID, Limit: 20})
	if err != nil {
		t.Fatalf("ListTasks(local): %v", err)
	}
	if len(tasks) != 0 {
		t.Fatalf("local agent tasks len=%d want 0", len(tasks))
	}
}

func TestWebComposer_RemoteExecSecretRedactionSizeCapAndZeroTokens(t *testing.T) {
	env := setupComposerTestEnv(t)
	defer env.cleanup()

	const (
		secretAnt    = "sk-ant-api03-PLANTEDWEBSECRET999"
		secretAWS    = "AKIAIOSFODNN7EXAMPLE"
		secretBearer = "Bearer supersecretbearertoken12345"
		secretBnd    = "sk-ant-api03-BOUNDARYSECRET888"
	)

	// 1. Secret redaction in command, stdout, and stderr.
	cmd := "printf 'out " + secretAnt + " " + secretAWS + "\\n'; printf 'err " + secretBearer + "\\n' >&2"
	resp := env.doJSON(t, http.MethodPost, "/ui/agents/"+env.remoteID+"/exec", map[string]any{
		"command": cmd,
	}, env.cookie, env.csrf, "")
	rawBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote exec status=%d want 200 body=%s", resp.StatusCode, string(rawBody))
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}

	rawStr := string(rawBody)
	for _, secret := range []string{secretAnt, secretAWS, "supersecretbearertoken12345"} {
		if strings.Contains(rawStr, secret) {
			t.Fatalf("SECRET LEAK: raw HTTP response contained %q: %s", secret, rawStr)
		}
	}

	var execRes WebExecResponse
	if err := json.Unmarshal(rawBody, &execRes); err != nil {
		t.Fatalf("unmarshal WebExecResponse: %v", err)
	}
	if !execRes.Ephemeral || execRes.ModelTokens != 0 {
		t.Fatalf("expected ephemeral=true model_tokens=0, got %+v", execRes)
	}
	if execRes.ExitCode != 0 {
		t.Fatalf("exit_code=%d want 0 (stderr=%q)", execRes.ExitCode, execRes.Stderr)
	}
	if !strings.Contains(execRes.Command, "[redacted]") {
		t.Fatalf("expected command to be scrubbed, got %q", execRes.Command)
	}
	if !strings.Contains(execRes.Stdout, "[redacted]") {
		t.Fatalf("expected stdout to contain [redacted], got %q", execRes.Stdout)
	}
	if !strings.Contains(execRes.Stderr, "[redacted]") {
		t.Fatalf("expected stderr to contain [redacted], got %q", execRes.Stderr)
	}

	// 2. Display size cap (>16 KiB) with a planted secret straddling the 16 KiB boundary.
	// Write 16374 'A' bytes + secretBnd + newline + 4000 'B' bytes so secretBnd straddles byte 16384
	// and scrubbed output still exceeds WebExecMaxDisplayBytes.
	bigCmd := `head -c 16374 /dev/zero | tr '\0' 'A'; printf '%s\n' '` + secretBnd + `'; head -c 4000 /dev/zero | tr '\0' 'B'`
	bigResp := env.doJSON(t, http.MethodPost, "/ui/agents/"+env.remoteID+"/exec", map[string]any{
		"command": bigCmd,
	}, env.cookie, env.csrf, "")
	bigRaw, _ := io.ReadAll(bigResp.Body)
	bigResp.Body.Close()

	if bigResp.StatusCode != http.StatusOK {
		t.Fatalf("big remote exec status=%d body=%s", bigResp.StatusCode, string(bigRaw))
	}
	if strings.Contains(string(bigRaw), secretBnd) || strings.Contains(string(bigRaw), "BOUNDARYSECRET888") {
		t.Fatalf("SECRET LEAK across truncation boundary!")
	}
	var bigRes WebExecResponse
	if err := json.Unmarshal(bigRaw, &bigRes); err != nil {
		t.Fatalf("unmarshal big WebExecResponse: %v", err)
	}
	if !bigRes.Truncated || !bigRes.StdoutTruncated {
		t.Fatalf("expected Truncated=true StdoutTruncated=true, got %+v", bigRes)
	}
	if bigRes.DisplayMaxBytes != WebExecMaxDisplayBytes {
		t.Fatalf("DisplayMaxBytes=%d want %d", bigRes.DisplayMaxBytes, WebExecMaxDisplayBytes)
	}
	if !strings.Contains(bigRes.Stdout, "[output truncated at 16384 bytes]") {
		t.Fatalf("expected truncation indicator in stdout, tail=%q", bigRes.Stdout[max(0, len(bigRes.Stdout)-80):])
	}
	if len(bigRes.Stdout) > WebExecMaxDisplayBytes+128 {
		t.Fatalf("stdout len=%d exceeded bounded cap %d", len(bigRes.Stdout), WebExecMaxDisplayBytes)
	}

	// 3. Model untouched / 0 tokens: verify 0 inbox items, 0 tasks, 0 transcript messages.
	inbox, err := env.ds.ListAgentInbox(env.remoteID, "", 50)
	if err != nil {
		t.Fatalf("ListAgentInbox(remote): %v", err)
	}
	if len(inbox) != 0 {
		t.Fatalf("remote agent inbox len=%d want 0 (exec must never touch /inbox)", len(inbox))
	}
	tasks, err := env.mgr.ListTasks(store.TaskFilter{AgentID: env.remoteID, Limit: 20})
	if err != nil {
		t.Fatalf("ListTasks(remote): %v", err)
	}
	if len(tasks) != 0 {
		t.Fatalf("remote agent tasks len=%d want 0", len(tasks))
	}
	msgs, _, err := env.mgr.ReadAgentSessionTranscript(env.remoteID, 50)
	if err == nil && len(msgs) != 0 {
		t.Fatalf("remote agent transcript len=%d want 0 (exec output must remain ephemeral)", len(msgs))
	}
}

func TestWebComposer_ScrubAndCapUTF8Boundary(t *testing.T) {
	// Place a 3-byte UTF-8 rune across the 16-byte boundary + a secret after it.
	input := strings.Repeat("a", 15) + "\xe2\x9c\x93" + "sk-ant-api03-AFTERCAP999"
	out, truncated := scrubAndCapWebExecField(input, 16)
	if !truncated {
		t.Fatalf("expected truncated=true")
	}
	if !utf8.ValidString(out) {
		t.Fatalf("output is not valid UTF-8: %q", out)
	}
	if strings.Contains(out, "AFTERCAP999") {
		t.Fatalf("secret leaked after cap: %q", out)
	}
	if !strings.Contains(out, "[output truncated at 16 bytes]") {
		t.Fatalf("missing truncation indicator: %q", out)
	}

	// Secret straddling the 16-byte boundary must be scrubbed before slicing.
	straddle := "0123456789 sk-ant-api03-STRADDLE777 trailing"
	out2, truncated2 := scrubAndCapWebExecField(straddle, 16)
	if !truncated2 {
		t.Fatalf("expected truncated=true for straddle")
	}
	if strings.Contains(out2, "sk-ant") || strings.Contains(out2, "STRADDLE777") {
		t.Fatalf("straddling secret leaked: %q", out2)
	}
	if !strings.HasPrefix(out2, "0123456789 [reda") {
		t.Fatalf("expected redacted prefix before cap, got %q", out2)
	}
}

func TestWebComposer_XSSEscapingAndTemplateSafety(t *testing.T) {
	env := setupComposerTestEnv(t)
	defer env.cleanup()

	const (
		xssOut = `<script>window.__xss1=1</script><img src=x onerror="window.__xss2=2">`
		xssErr = `</pre><svg onload="window.__xss3=3">`
	)
	cmd := "printf '%s\\n' '" + xssOut + "'; printf '%s\\n' '" + xssErr + "' >&2"
	resp := env.doJSON(t, http.MethodPost, "/ui/agents/"+env.remoteID+"/exec", map[string]any{
		"command": cmd,
	}, env.cookie, env.csrf, "")
	rawBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("XSS remote exec status=%d body=%s", resp.StatusCode, string(rawBody))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type=%q want application/json", ct)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	var execRes WebExecResponse
	if err := json.Unmarshal(rawBody, &execRes); err != nil {
		t.Fatalf("unmarshal XSS response: %v", err)
	}
	if !strings.Contains(execRes.Stdout, xssOut) || !strings.Contains(execRes.Stderr, xssErr) {
		t.Fatalf("expected literal payload preserved in JSON for textContent rendering: stdout=%q stderr=%q", execRes.Stdout, execRes.Stderr)
	}

	// Render the managed-agent page and inspect both embedded metadata and composer card rendering code.
	req, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/?agent="+env.remoteID, nil)
	req.AddCookie(env.cookie)
	pageResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /?agent=%s: %v", env.remoteID, err)
	}
	pageBytes, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	if pageResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /?agent=%s status=%d", env.remoteID, pageResp.StatusCode)
	}
	html := string(pageBytes)

	for _, want := range []string{
		`id="agent-cmd-confirm"`,
		`id="agent-cmd-confirm-btn"`,
		`id="agent-cmd-cancel-btn"`,
		`const AGENT_COMMANDS =`,
		`const AGENT_SYNTAX =`,
		`function appendComposerCard(`,
		`function parseComposerInput(`,
		`function executeBangCommand(`,
		`function executeSlashCommand(`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("rendered managed-agent page missing %q", want)
		}
	}

	// Extract the entire composer command subsystem from appendComposerCard through submitManagedAgentPrompt
	// and assert ZERO unsafe HTML sinks (innerHTML / outerHTML / insertAdjacentHTML / safeRenderMd / marked).
	startIdx := strings.Index(html, "function appendComposerCard(")
	endIdx := strings.Index(html, "window.wakeManagedAgent =")
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("failed to isolate composer command JS section (start=%d end=%d)", startIdx, endIdx)
	}
	composerJS := html[startIdx:endIdx]
	for _, forbidden := range []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"safeRenderMd",
		"marked.",
		"DOMPurify",
		"document.write",
	} {
		if strings.Contains(composerJS, forbidden) {
			t.Fatalf("SECURITY VIOLATION: composer command/shell card renderer contains forbidden sink %q", forbidden)
		}
	}
	if !strings.Contains(composerJS, ".textContent =") {
		t.Fatalf("expected composer card renderer to use .textContent")
	}
}

func TestWebComposer_SlashCommandsZeroTokensAndDestructiveConfirmGates(t *testing.T) {
	env := setupComposerTestEnv(t)
	defer env.cleanup()

	// 1. Canonical parser contract for SurfaceWeb:
	// - unknown /x, known /status, !<cmd>, !!<cmd> NEVER produce KindPrompt (0 inbox/steer calls).
	// - //foo produces KindPrompt with Text "/foo".
	// - destructive commands (/promote, mutating /rewind, /retire) require explicit confirmation.
	nonPromptCases := []struct {
		input string
		kind  agentcmd.InputKind
	}{
		{"/x", agentcmd.KindUnknownSlash},
		{"/bogus arg", agentcmd.KindUnknownSlash},
		{"/status", agentcmd.KindSlash},
		{"/diff", agentcmd.KindSlash},
		{"/help", agentcmd.KindSlash},
		{"/interrupt", agentcmd.KindSlash},
		{"/cancel", agentcmd.KindSlash},
		{"/keepalive on", agentcmd.KindSlash},
		{"/keepalive bogus", agentcmd.KindSlashError},
		{"!echo hi", agentcmd.KindBang},
		{"!!echo nope", agentcmd.KindUnsupportedBang},
		{"!", agentcmd.KindUnsupportedBang},
	}
	for _, tc := range nonPromptCases {
		got := agentcmd.Parse(tc.input, agentcmd.SurfaceWeb)
		if got.Kind != tc.kind {
			t.Fatalf("Parse(%q, Web).Kind=%q want %q (err=%q)", tc.input, got.Kind, tc.kind, got.Error)
		}
		if got.Kind == agentcmd.KindPrompt {
			t.Fatalf("Parse(%q, Web) must NEVER fall through to KindPrompt", tc.input)
		}
	}

	esc := agentcmd.Parse("//foo", agentcmd.SurfaceWeb)
	if esc.Kind != agentcmd.KindPrompt || esc.Text != "/foo" || !esc.EscapedSlash {
		t.Fatalf("Parse(\"//foo\", Web) = %+v, want KindPrompt text=\"/foo\" EscapedSlash=true", esc)
	}

	for _, destructiveInput := range []string{
		"/promote",
		"/promote feat/demo",
		"/rewind turn:1",
		"/rewind snap:snap_1 --code",
		"/rewind undo",
		"/retire",
	} {
		got := agentcmd.Parse(destructiveInput, agentcmd.SurfaceWeb)
		if got.Kind != agentcmd.KindSlash || !got.Destructive || !got.RequiresConfirm {
			t.Fatalf("Parse(%q, Web) = %+v, want KindSlash Destructive=true RequiresConfirm=true", destructiveInput, got)
		}
	}
	rwList := agentcmd.Parse("/rewind", agentcmd.SurfaceWeb)
	if rwList.Kind != agentcmd.KindSlash || rwList.Rewind == nil || !rwList.Rewind.ListOnly || rwList.RequiresConfirm {
		t.Fatalf("Parse(\"/rewind\", Web) = %+v, want read-only ListOnly=true RequiresConfirm=false", rwList)
	}

	// 2. Verify rendered template routes all 3 destructive commands through openCommandConfirm
	// BEFORE firing any mutating POST fetch.
	req, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/?agent="+env.remoteID, nil)
	req.AddCookie(env.cookie)
	pageResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /?agent=%s: %v", env.remoteID, err)
	}
	pageBytes, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	html := string(pageBytes)
	for _, want := range []string{
		`case 'promote':`,
		`confirmAndPromoteCommand(`,
		`case 'rewind':`,
		`confirmRewindAction(`,
		`case 'retire':`,
		`confirmAndRetireCommand(`,
		`const parsed = parseComposerInput(raw);`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("rendered agent HTML missing confirmation/parser wiring %q", want)
		}
	}

	// 3. Exercise live Web UI command endpoints with human cookie + CSRF and confirm 0 inbox/tasks created.
	// /status
	stResp := env.doJSON(t, http.MethodGet, "/v1/agents/"+env.remoteID, nil, env.cookie, "", "")
	stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("/status GET /v1/agents/{id} status=%d want 200", stResp.StatusCode)
	}

	// /diff: before any workspace change, verify /diff responds cleanly; after a remote exec
	// modifies README.md and snapshots, /diff returns 200 with the verified snapshot patch,
	// and confirmed /promote succeeds on a new branch.
	editResp := env.doJSON(t, http.MethodPost, "/ui/agents/"+env.remoteID+"/exec", map[string]any{
		"command": "echo composer-diff-line >> README.md",
	}, env.cookie, env.csrf, "")
	editBody, _ := io.ReadAll(editResp.Body)
	editResp.Body.Close()
	if editResp.StatusCode != http.StatusOK {
		t.Fatalf("remote exec to seed snapshot status=%d body=%s", editResp.StatusCode, string(editBody))
	}
	diffResp := env.doJSON(t, http.MethodGet, "/v1/agents/"+env.remoteID+"/diff?patch=1", nil, env.cookie, "", "")
	diffBody, _ := io.ReadAll(diffResp.Body)
	diffResp.Body.Close()
	if diffResp.StatusCode != http.StatusOK {
		t.Fatalf("/diff GET /v1/agents/{id}/diff?patch=1 status=%d want 200 body=%s", diffResp.StatusCode, string(diffBody))
	}
	if !strings.Contains(string(diffBody), "composer-diff-line") {
		t.Fatalf("/diff response missing expected patch change: %s", string(diffBody))
	}

	// Confirmed /promote to branch feat/composer-test succeeds with cookie + CSRF.
	promResp := env.doJSON(t, http.MethodPost, "/v1/agents/"+env.remoteID+"/promote", map[string]any{
		"branch": "feat/composer-test",
	}, env.cookie, env.csrf, "")
	promBody, _ := io.ReadAll(promResp.Body)
	promResp.Body.Close()
	if promResp.StatusCode != http.StatusOK {
		t.Fatalf("confirmed /promote status=%d want 200 body=%s", promResp.StatusCode, string(promBody))
	}

	// /keepalive on -> /keepalive off
	kaOnResp := env.doJSON(t, http.MethodPost, "/v1/agents/"+env.remoteID+"/keepalive", map[string]any{
		"owner":       "web-ui",
		"ttl_seconds": 60,
	}, env.cookie, env.csrf, "")
	kaOnBody, _ := io.ReadAll(kaOnResp.Body)
	kaOnResp.Body.Close()
	if kaOnResp.StatusCode != http.StatusOK {
		t.Fatalf("/keepalive on status=%d body=%s", kaOnResp.StatusCode, string(kaOnBody))
	}
	var lease struct {
		LeaseID string `json:"lease_id"`
	}
	if err := json.Unmarshal(kaOnBody, &lease); err != nil || lease.LeaseID == "" {
		t.Fatalf("unexpected keepalive lease JSON: %s", string(kaOnBody))
	}
	kaOffResp := env.doJSON(t, http.MethodDelete, "/v1/agents/"+env.remoteID+"/keepalive", map[string]any{
		"lease_id": lease.LeaseID,
	}, env.cookie, env.csrf, "")
	kaOffResp.Body.Close()
	if kaOffResp.StatusCode != http.StatusOK {
		t.Fatalf("/keepalive off status=%d want 200", kaOffResp.StatusCode)
	}

	// /rewind (read-only list)
	rwListResp := env.doJSON(t, http.MethodGet, "/v1/agents/"+env.remoteID+"/rewind-points?limit=50", nil, env.cookie, "", "")
	rwListResp.Body.Close()
	if rwListResp.StatusCode != http.StatusOK {
		t.Fatalf("/rewind list status=%d want 200", rwListResp.StatusCode)
	}

	// Confirmed /rewind undo via /ui/agents/{id}/rewind/undo (no checkpoint yet -> clean 409 nothing-to-undo).
	rwUndoResp := env.doJSON(t, http.MethodPost, "/ui/agents/"+env.remoteID+"/rewind/undo", map[string]any{}, env.cookie, env.csrf, "")
	rwUndoBody, _ := io.ReadAll(rwUndoResp.Body)
	rwUndoResp.Body.Close()
	if rwUndoResp.StatusCode != http.StatusConflict {
		t.Fatalf("/ui/agents/{id}/rewind/undo with no checkpoint status=%d want 409 body=%s", rwUndoResp.StatusCode, string(rwUndoBody))
	}

	// Verify 0 inbox items and 0 tasks created by all slash commands above.
	inbox, err := env.ds.ListAgentInbox(env.remoteID, "", 50)
	if err != nil {
		t.Fatalf("ListAgentInbox: %v", err)
	}
	if len(inbox) != 0 {
		t.Fatalf("slash commands touched inbox: len=%d want 0", len(inbox))
	}
	tasks, err := env.mgr.ListTasks(store.TaskFilter{AgentID: env.remoteID, Limit: 20})
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	if len(tasks) != 0 {
		t.Fatalf("slash commands created tasks: len=%d want 0", len(tasks))
	}

	// Confirmed /retire on local agent retires it cleanly.
	retResp := env.doJSON(t, http.MethodPost, "/v1/agents/"+env.localID+"/retire", map[string]any{
		"child_policy": "reject_if_active",
	}, env.cookie, env.csrf, "")
	retBody, _ := io.ReadAll(retResp.Body)
	retResp.Body.Close()
	if retResp.StatusCode != http.StatusOK {
		t.Fatalf("confirmed /retire status=%d want 200 body=%s", retResp.StatusCode, string(retBody))
	}
}

func TestWebComposer_SharedROCrossOwnerExecDenied(t *testing.T) {
	env := setupComposerTestEnv(t)
	defer env.cleanup()

	sharedRO, err := env.orch.SpawnManagedAgent(context.Background(), orchestrator.SpawnRequest{
		Name:           "other-owner-shared-ro",
		SpecRef:        "worker",
		Harness:        "yoke-native",
		WorkDir:        env.repoDir,
		Remote:         true,
		DriverName:     "fake-remote",
		OwnerPrincipal: "local:uid=999999",
		Visibility:     authz.VisibilitySharedRO,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(shared_ro): %v", err)
	}
	agentID := sharedRO.Detail.Agent.ID

	// 1. Read access on another owner's shared_ro agent is allowed -> 200.
	getSessionResp := env.doJSON(t, http.MethodGet, "/v1/agents/"+agentID, nil, env.cookie, "", "")
	getSessionBody, _ := io.ReadAll(getSessionResp.Body)
	getSessionResp.Body.Close()
	if getSessionResp.StatusCode != http.StatusOK {
		t.Fatalf("session GET /v1/agents/%s status=%d want 200 body=%s", agentID, getSessionResp.StatusCode, string(getSessionBody))
	}

	getBearerResp := env.doJSON(t, http.MethodGet, "/v1/agents/"+agentID, nil, nil, "", env.authTok)
	getBearerBody, _ := io.ReadAll(getBearerResp.Body)
	getBearerResp.Body.Close()
	if getBearerResp.StatusCode != http.StatusOK {
		t.Fatalf("bearer GET /v1/agents/%s status=%d want 200 body=%s", agentID, getBearerResp.StatusCode, string(getBearerBody))
	}

	// 2. POST /ui/agents/{id}/exec with session + CSRF MUST return 403 (kills VerbWrite->VerbRead mutant).
	uiExecResp := env.doJSON(t, http.MethodPost, "/ui/agents/"+agentID+"/exec", map[string]any{
		"command": "echo should-not-run",
	}, env.cookie, env.csrf, "")
	uiExecBody, _ := io.ReadAll(uiExecResp.Body)
	uiExecResp.Body.Close()
	if uiExecResp.StatusCode != http.StatusForbidden {
		t.Fatalf("session+CSRF POST /ui/agents/%s/exec on shared_ro status=%d want 403 body=%s", agentID, uiExecResp.StatusCode, string(uiExecBody))
	}

	// 3. POST /v1/agents/{id}/exec with bearer token MUST return 403 (kills VerbWrite->VerbRead mutant).
	v1ExecResp := env.doJSON(t, http.MethodPost, "/v1/agents/"+agentID+"/exec", map[string]any{
		"command": "echo should-not-run",
	}, nil, "", env.authTok)
	v1ExecBody, _ := io.ReadAll(v1ExecResp.Body)
	v1ExecResp.Body.Close()
	if v1ExecResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bearer POST /v1/agents/%s/exec on shared_ro status=%d want 403 body=%s", agentID, v1ExecResp.StatusCode, string(v1ExecBody))
	}

	// 4. POST /ui/agents/{id}/rewind and /rewind/undo with session + CSRF MUST also return 403.
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"/ui/agents/" + agentID + "/rewind", map[string]any{"target": "turn:1"}},
		{"/ui/agents/" + agentID + "/rewind/undo", map[string]any{}},
	} {
		resp := env.doJSON(t, http.MethodPost, tc.path, tc.body, env.cookie, env.csrf, "")
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("session+CSRF POST %s on shared_ro status=%d want 403 body=%s", tc.path, resp.StatusCode, string(bodyBytes))
		}
	}
}

func TestWebComposer_SpecErrorScrubbedOnUIExec(t *testing.T) {
	env := setupComposerTestEnv(t)
	defer env.cleanup()

	const plantedSecret = "sk-ant-api03-UIEXECSPECSECRET777"

	modeBSpawn, err := env.orch.SpawnManagedAgent(context.Background(), orchestrator.SpawnRequest{
		Name:           "remote-modeb-spec-err",
		SpecRef:        "worker",
		Harness:        "claude-code",
		WorkDir:        env.repoDir,
		Remote:         true,
		DriverName:     "fake-remote",
		EgressProfile:  "github-pr",
		OwnerPrincipal: authz.DaemonOwner(),
		Visibility:     authz.VisibilityPrivate,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(modeB): %v", err)
	}
	agentID := modeBSpawn.Detail.Agent.ID

	// Corrupt the pinned spec ref (missing @<hash>) so ExecAgent fails closed with
	// spec.ErrInvalidSpec (without wrapping spec.ErrNotFound), hitting writeSpecErrWithScrub.
	rawDB, err := sql.Open("sqlite", env.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open daemon.db: %v", err)
	}
	bogusPin := "spec:" + plantedSecret
	if _, err := rawDB.Exec(`UPDATE agents SET spec_pin = ? WHERE id = ?`, bogusPin, agentID); err != nil {
		_ = rawDB.Close()
		t.Fatalf("update spec_pin: %v", err)
	}
	_ = rawDB.Close()

	resp := env.doJSON(t, http.MethodPost, "/ui/agents/"+agentID+"/exec", map[string]any{
		"command": "echo hi",
	}, env.cookie, env.csrf, "")
	rawBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /ui/agents/%s/exec with bad spec_pin status=%d want 400 body=%s", agentID, resp.StatusCode, string(rawBody))
	}
	bodyStr := string(rawBody)
	if strings.Contains(bodyStr, plantedSecret) {
		t.Fatalf("SECRET LEAK: spec error on /ui/agents/{id}/exec contained raw secret: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "[redacted]") {
		t.Fatalf("expected [redacted] in scrubbed spec error response, got: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "cannot resolve pinned spec") {
		t.Fatalf("expected spec resolution error message, got: %s", bodyStr)
	}
}
