package web_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/web"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func TestWebUI_ManagedAgentsSidebarDetailXSSAndRedaction(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	prov := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, ds, prov)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "holder-web-test", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	// Spawn a remote managed agent with XSS payload in name + last_error.
	remDet, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_web_rem1",
			Name:    `rem-<script>alert(1)</script>`,
			Origin:  store.AgentOriginManaged,
			Kind:    "worker",
			State:   store.AgentStateIdleWarm,
			Harness: "yoke-native",
		},
		WorkDir:         tmp,
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "staging-drv",
		WorkspaceID:     "ws_web_1",
		IsolationLevel:  "I3",
		AccessMode:      "rw",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(remote): %v", err)
	}
	if remDet.Environment == nil {
		t.Fatalf("expected remote environment created")
	}
	if err := ds.UpdateEnvironmentLastSnapshot(fence, remDet.Environment.ID, "snap_web_42", now); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(fence, remDet.Environment.ID, "sb_web_1", "remote://staging/sb_web_1", "error", `<img src=x onerror=alert(2)> sk-ant-api03-WEBERRORSECRET999 Bearer webtok123456`, now); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID: remDet.Agent.ID,
		State:   store.AgentStateIdleWarm,
		Task: &store.Task{
			ID:          "tsk_web_scrub",
			AgentID:     remDet.Agent.ID,
			Prompt:      "check API_KEY=topsecretpromptval",
			Status:      store.TaskStatusCompleted,
			Outcome:     "completed",
			Report:      "done with sk-ant-api03-REPORTSECRET777",
			CompletedAt: now.Format(time.RFC3339Nano),
		},
	}, now); err != nil {
		t.Fatalf("CommitTurnOutcome: %v", err)
	}

	// Spawn a held local managed agent (verify hold_id never leaks in HTML!).
	_, err = ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_web_held1",
			Name:    "held-local",
			Origin:  store.AgentOriginManaged,
			Kind:    "worker",
			State:   store.AgentStateSleeping,
			Harness: "claude-code",
		},
		WorkDir:         tmp,
		EnvironmentKind: "local_dir",
		IsolationLevel:  "I2",
		AccessMode:      "rw",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(local): %v", err)
	}
	if _, err := ds.AcquireAgentHold(fence, store.AgentHold{
		AgentID:         "agt_web_held1",
		HoldID:          "hld_super_secret_token_999",
		WrapperPID:      12345,
		NativeSessionID: "11111111-1111-1111-1111-111111111111",
		WorkDir:         tmp,
		TTLSeconds:      30,
	}, now); err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}

	apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	h := webSrv.Handler()

	// Sign in via one-time login nonce.
	maNonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+maNonce.LoginPath, nil)
	loginReq.RemoteAddr = "127.0.0.1:4242"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("GET /ui/login status=%d", loginRec.Code)
	}
	uiCookie := loginRec.Result().Cookies()[0]

	// 1. Sidebar GET / lists both managed agents with placement badges and held/error badges.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.AddCookie(uiCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Managed Agents",
		"/?agent=" + remDet.Agent.ID,
		"[remote:staging-drv I3]",
		"/?agent=agt_web_held1",
		"[local I2]",
		">held<",
		">error<",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET / missing %q", want)
		}
	}
	// XSS & hold_id redaction checks!
	for _, forbidden := range []string{`<script>alert(1)</script>`, `<img src=x onerror=alert(2)>`, `hld_super_secret_token_999`} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("GET / leaked unescaped/secret string %q", forbidden)
		}
	}

	// 2. Selecting managed agent GET /?agent=<id> loads live SSE view, diff button, interrupt button, escaped last_error.
	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/?agent="+remDet.Agent.ID, nil)
	req2.RemoteAddr = "127.0.0.1:4242"
	req2.AddCookie(uiCookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /?agent=... status=%d", rec2.Code)
	}
	body2 := rec2.Body.String()
	for _, want := range []string{
		`EventSource('/v1/agents/' + encodeURIComponent(AGENT_ID) + '/events' + (esQuery ? '?' + esQuery : ''))`,
		`toggleManagedAgentDiff()`,
		`interruptManagedAgent()`,
		`snap: snap_web_42`,
		`&lt;img src=x onerror=alert(2)&gt;`,
	} {
		if !strings.Contains(body2, want) {
			t.Fatalf("GET /?agent=... missing %q", want)
		}
	}
	if strings.Contains(body2, `<img src=x onerror=alert(2)>`) || strings.Contains(body2, `<script>alert(1)</script>`) {
		t.Fatalf("GET /?agent=... leaked raw XSS payload")
	}
	for _, secret := range []string{"WEBERRORSECRET999", "webtok123456", "topsecretpromptval", "REPORTSECRET777"} {
		if strings.Contains(body2, secret) {
			t.Fatalf("GET /?agent=... leaked unredacted secret %q in Web UI HTML", secret)
		}
	}
	if !strings.Contains(body2, "[redacted]") {
		t.Fatalf("GET /?agent=... missing [redacted] marker")
	}

	// 3. HTMX sidebar partial /ui/sessions-list includes managed agents too.
	req3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/ui/sessions-list?active_agent="+remDet.Agent.ID, nil)
	req3.RemoteAddr = "127.0.0.1:4242"
	req3.AddCookie(uiCookie)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), "[remote:staging-drv I3]") {
		t.Fatalf("GET /ui/sessions-list failed: code=%d body=%s", rec3.Code, rec3.Body.String())
	}
}

func TestWebServer_B2_ExecAndShellRequireBearerTokenEvenOnLoopbackAndTrustedCIDR(t *testing.T) {
	for _, tc := range []struct {
		name      string
		authToken string
		remoteIP  string
	}{
		{name: "loopback_no_token_configured", authToken: "", remoteIP: "127.0.0.1:5000"},
		{name: "loopback_with_token_configured", authToken: "secret-web-bearer", remoteIP: "127.0.0.1:5000"},
		{name: "trusted_cidr_with_token_configured", authToken: "secret-web-bearer", remoteIP: "10.0.0.5:5000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfg := config.Default()
			cfg.DataDir = tmp
			cfg.ListenAddr = "127.0.0.1:0"
			cfg.AuthToken = tc.authToken
			cfg.TrustedCIDRs = []string{"10.0.0.0/24"}
			cfg.Normalize()

			ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
			if err != nil {
				t.Fatalf("OpenDaemonStore: %v", err)
			}
			defer ds.Close()

			prov := provider.NewRouter(cfg)
			mgr, err := sessionmanager.New(cfg, ds, prov)
			if err != nil {
				t.Fatalf("sessionmanager.New: %v", err)
			}
			defer mgr.Close()

			apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
			apiSrv.SetAuthToken(cfg.AuthToken)
			webSrv, err := web.NewServer(cfg, mgr, apiSrv)
			if err != nil {
				t.Fatalf("web.NewServer: %v", err)
			}
			h := webSrv.Handler()

			for _, path := range []string{"/v1/agents/agt_1/exec", "/v1/agents/agt_1/shell"} {
				// 1. Missing Authorization header -> MUST be 401 Unauthorized!
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(`{"command":"id"}`))
				req.RemoteAddr = tc.remoteIP
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("POST %s without Bearer (remote=%s tokenSet=%v): got %d, want 401 (body=%s)",
						path, tc.remoteIP, tc.authToken != "", rec.Code, rec.Body.String())
				}

				// 2. Wrong Bearer token -> MUST be 401 Unauthorized!
				reqWrong := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(`{"command":"id"}`))
				reqWrong.RemoteAddr = tc.remoteIP
				reqWrong.Header.Set("Authorization", "Bearer wrong-token")
				recWrong := httptest.NewRecorder()
				h.ServeHTTP(recWrong, reqWrong)
				if recWrong.Code != http.StatusUnauthorized {
					t.Fatalf("POST %s wrong Bearer: got %d, want 401", path, recWrong.Code)
				}

				// 3. Valid Bearer token (when configured) passes auth middleware (reaches handler -> 503 no orchestrator, NOT 401!).
				if tc.authToken != "" {
					reqOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(`{"command":"id"}`))
					reqOK.RemoteAddr = tc.remoteIP
					reqOK.Header.Set("Authorization", "Bearer "+tc.authToken)
					recOK := httptest.NewRecorder()
					h.ServeHTTP(recOK, reqOK)
					if recOK.Code == http.StatusUnauthorized {
						t.Fatalf("POST %s valid Bearer unexpectedly got 401: %s", path, recOK.Body.String())
					}
				}
			}
		})
	}
}

func TestWebUI_ErroredBlockedDegradedAndRetiredAgentControls(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	prov := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, ds, prov)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "holder-web-err-ui", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	blockedDet, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_web_blocked1",
			Name:    "broken-worker",
			Origin:  store.AgentOriginManaged,
			Kind:    "worker",
			State:   store.AgentStateSleeping,
			Harness: "yoke-native",
		},
		WorkDir:         tmp,
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "staging-drv",
		WorkspaceID:     "ws_web_blk",
		IsolationLevel:  "I3",
		AccessMode:      "rw",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(blocked): %v", err)
	}
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:            blockedDet.Agent.ID,
		State:              store.AgentStateSleeping,
		Blocked:            true,
		BlockedKind:        `launch_failed<script>alert(3)</script>`,
		BlockedPayloadJSON: `{"token":"sk-ant-api03-BLOCKEDPAYLOADSECRET123"}`,
	}, now); err != nil {
		t.Fatalf("CommitTurnOutcome(blocked): %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(fence, blockedDet.Environment.ID, "sb_web_blk", "remote://staging/sb_web_blk", "degraded", `<img src=x onerror=alert(4)> sk-ant-api03-LASTERRSECRET999`, now); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	if err := ds.SetEnvironmentSnapshotPendingFenced(fence, blockedDet.Environment.ID, true, now); err != nil {
		t.Fatalf("SetEnvironmentSnapshotPendingFenced: %v", err)
	}

	// Retired agent to verify retired banner & disabled controls.
	_, err = ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_web_retired1",
			Name:    "retired-worker",
			Origin:  store.AgentOriginManaged,
			Kind:    "worker",
			State:   store.AgentStateSleeping,
			Harness: "yoke-native",
		},
		WorkDir:         tmp,
		EnvironmentKind: "local_dir",
		IsolationLevel:  "I2",
		AccessMode:      "rw",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(retired): %v", err)
	}
	if _, err := ds.RetireAgent("agt_web_retired1", store.RetireRejectIfActive, now); err != nil {
		t.Fatalf("RetireAgent(agt_web_retired1): %v", err)
	}

	apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	h := webSrv.Handler()

	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+nonce.LoginPath, nil)
	loginReq.RemoteAddr = "127.0.0.1:4242"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("GET /ui/login status=%d", loginRec.Code)
	}
	uiCookie := loginRec.Result().Cookies()[0]

	// 1. Blocked + degraded + unsnapshotted agent view.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/?agent=agt_web_blocked1", nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.AddCookie(uiCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /?agent=agt_web_blocked1 status=%d", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`Blocked: launch_failed&lt;script&gt;alert(3)&lt;/script&gt;`,
		`>Degraded<`,
		`>Unsnapshotted<`,
		`&lt;img src=x onerror=alert(4)&gt;`,
		`[redacted]`,
		`wakeManagedAgent()`,
		`toggleManagedAgentLogs()`,
		`retireManagedAgent()`,
		`id="agent-logs-panel"`,
		`id="agent-retire-confirm"`,
		`id="agent-composer-error"`,
		`window.yokeCSRFHeaders({ 'Content-Type': 'application/json' })`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("blocked agent HTML missing %q", want)
		}
	}
	for _, forbidden := range []string{
		`<script>alert(3)</script>`,
		`<img src=x onerror=alert(4)>`,
		`LASTERRSECRET999`,
		`BLOCKEDPAYLOADSECRET123`,
	} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("blocked agent HTML leaked unescaped/secret string %q", forbidden)
		}
	}

	// 2. Retired agent view renders retired banner and disables mutating actions + composer.
	reqRet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/?agent=agt_web_retired1", nil)
	reqRet.RemoteAddr = "127.0.0.1:4242"
	reqRet.AddCookie(uiCookie)
	recRet := httptest.NewRecorder()
	h.ServeHTTP(recRet, reqRet)
	if recRet.Code != http.StatusOK {
		t.Fatalf("GET /?agent=agt_web_retired1 status=%d", recRet.Code)
	}
	retHTML := recRet.Body.String()
	for _, want := range []string{
		`id="agent-retired-banner"`,
		`Agent is retired.`,
		`id="agent-wake-btn" onclick="wakeManagedAgent()" disabled`,
		`id="agent-interrupt-btn" onclick="interruptManagedAgent()" disabled`,
		`id="agent-retire-btn" onclick="retireManagedAgent()" disabled`,
		`id="agent-prompt-input" class="composer-input" rows="2" disabled`,
		`id="agent-send-btn" disabled`,
		`id="agent-logs-btn" onclick="toggleManagedAgentLogs()">Logs</button>`,
	} {
		if !strings.Contains(retHTML, want) {
			t.Fatalf("retired agent HTML missing %q", want)
		}
	}
}

type webTestFailingSnapshotDriver struct {
	*fakedriver.Driver
	failSnapshots atomic.Bool
}

func (f *webTestFailingSnapshotDriver) FSManifest(ctx context.Context, req sandboxdriver.FSManifestReq) (sandboxdriver.FSManifestResp, error) {
	if f.failSnapshots.Load() {
		return sandboxdriver.FSManifestResp{}, errors.New("injected fs.manifest outage")
	}
	return f.Driver.FSManifest(ctx, req)
}

func (f *webTestFailingSnapshotDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	if f.failSnapshots.Load() {
		return sandboxdriver.FSDownloadResp{}, errors.New("injected fs.download outage")
	}
	return f.Driver.FSDownload(ctx, req)
}

func initWebTestGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"commit", "-q", "-m", "init"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	return repo
}

func TestWebUI_ManagedAgentActions_AuthCSRFLogsWakeAndRetireUnsnapshottedSafety(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	repo := initWebTestGitRepo(t)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, ds, prov)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	baseDrv, err := fakedriver.New(fakedriver.Config{
		DriverName:      "fake-web-deg-drv",
		IsolationLevels: []string{"I3"},
	})
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	faultDrv := &webTestFailingSnapshotDriver{Driver: baseDrv}

	drvSrv := sandboxdriver.NewServer(faultDrv)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = drvSrv.Serve(srvCtx, c2sR, s2cW)
	}()
	t.Cleanup(func() {
		srvCancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		<-srvDone
	})

	drvCli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	t.Cleanup(func() { _ = drvCli.Close() })

	remProv, err := remote.NewProviderWithClient(remote.Config{
		Name:             "fake-remote",
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	}, drvCli)
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	t.Cleanup(func() { _ = remProv.Close() })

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
		AsyncSnapshotRetryBase:      5 * time.Second,
		AsyncSnapshotRetryMax:       10 * time.Second,
		SnapshotCoverageWaitTimeout: 5 * time.Second,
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
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	readyDL := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(readyDL) {
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetOrchestrator(orch)
	t.Cleanup(func() { _ = apiSrv.Close() })
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	h := webSrv.Handler()

	// Spawn a remote managed agent owned by DaemonOwner.
	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:           "web-deg-agent",
		SpecRef:        "worker",
		Harness:        "yoke-native",
		WorkDir:        repo,
		Remote:         true,
		DriverName:     "fake-remote",
		OwnerPrincipal: authz.DaemonOwner(),
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	// Seed a task with a secret to verify /logs scrubs secrets through Web UI.
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatalf("expected active leader fence")
	}
	now := time.Now().UTC()
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID: agID,
		State:   store.AgentStateSleeping,
		Task: &store.Task{
			ID:          "tsk_web_log_secret",
			AgentID:     agID,
			Prompt:      "debug token sk-ant-api03-LOGSECRET888",
			Status:      store.TaskStatusCompleted,
			Outcome:     "completed",
			Report:      "ok",
			CompletedAt: now.Format(time.RFC3339Nano),
		},
	}, now); err != nil {
		t.Fatalf("CommitTurnOutcome: %v", err)
	}

	// Seed a cross-owner private agent to verify owner authz is preserved.
	if _, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:             "agt_other_owner_priv",
			Name:           "other-owner-priv",
			Origin:         store.AgentOriginManaged,
			Kind:           "worker",
			State:          store.AgentStateSleeping,
			Harness:        "yoke-native",
			OwnerPrincipal: "local:uid=999999",
			Visibility:     authz.VisibilityPrivate,
		},
		WorkDir:         tmp,
		EnvironmentKind: "local_dir",
		IsolationLevel:  "I2",
		AccessMode:      "rw",
	}, now); err != nil {
		t.Fatalf("SpawnManagedAgent(other owner): %v", err)
	}

	// Sign in via one-time login nonce and extract per-login CSRF token from GET /?agent=<id>.
	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+nonce.LoginPath, nil)
	loginReq.RemoteAddr = "127.0.0.1:4242"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("GET /ui/login status=%d", loginRec.Code)
	}
	uiCookie := loginRec.Result().Cookies()[0]

	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/?agent="+agID, nil)
	idxReq.RemoteAddr = "127.0.0.1:4242"
	idxReq.AddCookie(uiCookie)
	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET /?agent=%s status=%d", agID, idxRec.Code)
	}
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	m := reCSRF.FindSubmatch(idxRec.Body.Bytes())
	if len(m) != 2 {
		t.Fatalf("expected window.YOKE_UI_CSRF in signed-in HTML")
	}
	csrfTok := string(m[1])

	doWebReq := func(method, path, body string, cookie *http.Cookie, csrf string, extraHeaders map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:4242"
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-Yoke-UI-CSRF", csrf)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated requests (no cookie, no Bearer) MUST be rejected with 401!
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/agents/" + agID + "/logs?tail=50", ""},
		{http.MethodPost, "/v1/agents/" + agID + "/wake", `{"trigger_source":"web"}`},
		{http.MethodPost, "/v1/agents/" + agID + "/retire", `{"child_policy":"reject_if_active"}`},
	} {
		rec := doWebReq(tc.method, tc.path, tc.body, nil, "", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d (%s), want 401", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Signed-in cookie with MISSING or WRONG CSRF header on mutating endpoints MUST be rejected with 401!
	for _, badCSRF := range []string{"", "wrong-csrf-token"} {
		for _, tc := range []struct{ path, body string }{
			{"/v1/agents/" + agID + "/wake", `{"trigger_source":"web"}`},
			{"/v1/agents/" + agID + "/retire", `{"child_policy":"reject_if_active"}`},
			{"/v1/agents/" + agID + "/inbox", `{"sender_id":"web","body":"hi"}`},
			{"/v1/agents/" + agID + "/interrupt", `{}`},
		} {
			rec := doWebReq(http.MethodPost, tc.path, tc.body, uiCookie, badCSRF, nil)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("POST %s csrf=%q = %d (%s), want 401", tc.path, badCSRF, rec.Code, rec.Body.String())
			}
		}
	}

	// 3. Cross-origin POST even with cookie + CSRF MUST be rejected with 403!
	crossOriginRec := doWebReq(http.MethodPost, "/v1/agents/"+agID+"/wake", `{"trigger_source":"web"}`, uiCookie, csrfTok, map[string]string{
		"Sec-Fetch-Site": "cross-site",
		"Origin":         "https://evil.example.com",
	})
	if crossOriginRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST /wake = %d, want 403", crossOriginRec.Code)
	}

	// 3b. Encoded slash (%2F) in /v1/agents/... path MUST be rejected with 400 Bad Request!
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/agents/" + agID + "%2Flogs?tail=50", ""},
		{http.MethodPost, "/v1/agents/" + agID + "%2Fwake", `{"trigger_source":"web"}`},
		{http.MethodPost, "/v1/agents/" + agID + "%2Fretire", `{"child_policy":"reject_if_active"}`},
	} {
		rec := doWebReq(tc.method, tc.path, tc.body, uiCookie, csrfTok, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("encoded slash %s %s = %d (%s), want 400", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 4. Cross-owner private agent MUST be rejected with 403 even with valid session + CSRF!
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/agents/agt_other_owner_priv/logs?tail=50", ""},
		{http.MethodPost, "/v1/agents/agt_other_owner_priv/wake", `{"trigger_source":"web"}`},
		{http.MethodPost, "/v1/agents/agt_other_owner_priv/retire", `{"child_policy":"reject_if_active"}`},
	} {
		rec := doWebReq(tc.method, tc.path, tc.body, uiCookie, csrfTok, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-owner %s %s = %d (%s), want 403", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 5. Valid Web UI session succeeds on GET /v1/agents/{id}/logs?tail=50 and redacts secrets.
	logsRec := doWebReq(http.MethodGet, "/v1/agents/"+agID+"/logs?tail=50", "", uiCookie, "", nil)
	if logsRec.Code != http.StatusOK {
		t.Fatalf("GET /logs = %d (%s), want 200", logsRec.Code, logsRec.Body.String())
	}
	if strings.Contains(logsRec.Body.String(), "LOGSECRET888") {
		t.Fatalf("GET /logs leaked unredacted secret: %s", logsRec.Body.String())
	}
	var logsResp api.AgentLogsResponse
	if err := json.Unmarshal(logsRec.Body.Bytes(), &logsResp); err != nil {
		t.Fatalf("decode AgentLogsResponse: %v", err)
	}
	if logsResp.AgentID != agID || len(logsResp.Tasks) == 0 {
		t.Fatalf("unexpected AgentLogsResponse: %+v", logsResp)
	}

	// 6. Valid Web UI session + CSRF succeeds on POST /v1/agents/{id}/wake (202 Accepted).
	wakeRec := doWebReq(http.MethodPost, "/v1/agents/"+agID+"/wake", `{"trigger_source":"web","wake_mode":"auto"}`, uiCookie, csrfTok, nil)
	if wakeRec.Code != http.StatusAccepted {
		t.Fatalf("POST /wake = %d (%s), want 202", wakeRec.Code, wakeRec.Body.String())
	}

	// 7. Materialize remote sandbox, inject snapshot outage, mutate file -> degraded + snapshot_pending=true.
	if _, err := orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agID,
		Argv:    []string{"/bin/sh", "-c", "true"},
	}); err != nil {
		t.Fatalf("ExecAgent(warmup): %v", err)
	}
	if _, err := orch.DiffAgentWorkspace(ctx, agID); err != nil {
		t.Fatalf("DiffAgentWorkspace(warmup): %v", err)
	}
	faultDrv.failSnapshots.Store(true)
	if _, err := orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agID,
		Argv:    []string{"/bin/sh", "-c", "printf 'unsaved\\n' > README.md"},
	}); err != nil {
		t.Fatalf("ExecAgent(mutate): %v", err)
	}

	degDL := time.Now().Add(5 * time.Second)
	for {
		det, derr := ds.GetAgentDetail(agID)
		if derr == nil && det.Environment != nil && det.Environment.State == "degraded" && det.Environment.SnapshotPending {
			break
		}
		if time.Now().After(degDL) {
			t.Fatalf("timed out waiting for degraded + snapshot_pending environment, last detail=%+v err=%v", det, derr)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 8. Retire WITHOUT discard_unsnapshotted through Web UI authenticated handler MUST refuse with 409!
	retire409Rec := doWebReq(http.MethodPost, "/v1/agents/"+agID+"/retire", `{"child_policy":"reject_if_active"}`, uiCookie, csrfTok, nil)
	if retire409Rec.Code != http.StatusConflict {
		t.Fatalf("POST /retire without discard_unsnapshotted = %d (%s), want 409", retire409Rec.Code, retire409Rec.Body.String())
	}
	if !strings.Contains(retire409Rec.Body.String(), "--discard-unsnapshotted") {
		t.Fatalf("409 response must mention --discard-unsnapshotted, got: %s", retire409Rec.Body.String())
	}
	if detMid, err := ds.GetAgentDetail(agID); err != nil || detMid.Agent.State == store.AgentStateRetired {
		t.Fatalf("refused retire unexpectedly retired agent: det=%+v err=%v", detMid, err)
	}
	if orch.LiveRemoteSandboxID(agID) == "" {
		t.Fatalf("refused retire unexpectedly destroyed live unsnapshotted sandbox")
	}

	// 9. Second-step explicit retire WITH discard_unsnapshotted=true MUST succeed (200) and record work_lost=true!
	retire200Rec := doWebReq(http.MethodPost, "/v1/agents/"+agID+"/retire", `{"child_policy":"reject_if_active","discard_unsnapshotted":true}`, uiCookie, csrfTok, nil)
	if retire200Rec.Code != http.StatusOK {
		t.Fatalf("POST /retire with discard_unsnapshotted=true = %d (%s), want 200", retire200Rec.Code, retire200Rec.Body.String())
	}
	detAfter, err := ds.GetAgentDetail(agID)
	if err != nil {
		t.Fatalf("GetAgentDetail(after retire): %v", err)
	}
	if detAfter.Agent.State != store.AgentStateRetired {
		t.Fatalf("agent state after discard retire = %q, want retired", detAfter.Agent.State)
	}
	if !detAfter.WorkLost {
		t.Fatalf("expected WorkLost=true recorded after explicit discard_unsnapshotted retire, got false (env=%+v)", detAfter.Environment)
	}
}

type staticWebTestLLM struct{}

func (staticWebTestLLM) Name() string             { return "static-web-test-llm" }
func (staticWebTestLLM) ContextWindow(string) int { return 64000 }
func (staticWebTestLLM) Generate(_ context.Context, _ provider.GenerateRequest) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "completed turn response"}}}, nil
}
func (s staticWebTestLLM) GenerateStream(ctx context.Context, req provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	if cb.OnTextDelta != nil {
		cb.OnTextDelta("completed turn response")
	}
	return s.Generate(ctx, req)
}

func TestWebUI_ManagedAgentSSECursorAndNoReloadLoopOnRunEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Model = "test-model"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, staticWebTestLLM{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    staticWebTestLLM{},
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	pdrv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           pdrv,
		SpecIndex:        mgr.SpecIndex(),
		Descriptors:      spec.DefaultDescriptorCatalog(),
		RuntimeIsolation: "I2",
		TickInterval:     50 * time.Millisecond,
		MemoryRootDir:    filepath.Join(tmp, "memory"),
		ProcAlive:        func(pid int, _ uint64) bool { return pid == 999999 },
		SessionProcAlive: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	octx, ocancel := context.WithCancel(context.Background())
	orch.Start(octx)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	readyDL := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(readyDL) {
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:             "agt_web_sse_cursor",
		Name:           "sse-cursor-worker",
		SpecRef:        "worker",
		Harness:        "yoke-native",
		WorkDir:        tmp,
		Prompt:         "Finish one turn",
		OwnerPrincipal: authz.DaemonOwner(),
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	turnDL := time.Now().Add(10 * time.Second)
	for {
		det, derr := ds.GetAgentDetail(agID)
		if derr == nil && det.Agent.State == store.AgentStateIdleWarm && orch.LastAgentEventSeq(agID) > 0 {
			break
		}
		if time.Now().After(turnDL) {
			t.Fatalf("timed out waiting for completed turn with non-zero stream seq (seq=%d det=%+v err=%v)",
				orch.LastAgentEventSeq(agID), det, derr)
		}
		time.Sleep(25 * time.Millisecond)
	}

	wantEpoch := orch.StreamEpoch()
	wantSeq := orch.LastAgentEventSeq(agID)
	if wantEpoch == "" || wantSeq <= 0 {
		t.Fatalf("expected non-empty epoch and seq > 0 after completed turn, got epoch=%q seq=%d", wantEpoch, wantSeq)
	}

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetOrchestrator(orch)
	t.Cleanup(func() { _ = apiSrv.Close() })
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	ts := httptest.NewServer(webSrv.Handler())
	t.Cleanup(ts.Close)

	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	loginResp, err := noRedirect.Get(ts.URL + nonce.LoginPath)
	if err != nil || loginResp.StatusCode != http.StatusSeeOther || len(loginResp.Cookies()) == 0 {
		t.Fatalf("GET /ui/login failed: resp=%v err=%v", loginResp, err)
	}
	_ = loginResp.Body.Close()
	uiCookie := loginResp.Cookies()[0]

	// 1. Rendered managed-agent HTML embeds the live (epoch, after_seq) cursor into EventSource.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/?agent="+agID, nil)
	req.AddCookie(uiCookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /?agent=%s failed: resp=%v err=%v", agID, resp, err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	html := string(htmlBytes)

	wantEpochDecl := fmt.Sprintf("const AGENT_STREAM_EPOCH = %q;", wantEpoch)
	reSeq := regexp.MustCompile(`const AGENT_STREAM_SEQ = (\d+);`)
	seqMatch := reSeq.FindStringSubmatch(html)
	if len(seqMatch) != 2 {
		t.Fatalf("rendered managed-agent HTML missing const AGENT_STREAM_SEQ = <n>;")
	}
	var gotSeq int64
	if _, err := fmt.Sscanf(seqMatch[1], "%d", &gotSeq); err != nil || gotSeq < wantSeq || gotSeq <= 0 {
		t.Fatalf("rendered AGENT_STREAM_SEQ = %q (parsed %d), want >= %d", seqMatch[1], gotSeq, wantSeq)
	}
	for _, want := range []string{
		wantEpochDecl,
		`esParams.set('epoch', AGENT_STREAM_EPOCH)`,
		`esParams.set('after_seq', String(AGENT_STREAM_SEQ))`,
		`yoke_agent_gap_reload_`,
		`id="agent-live-spinner"`,
		`id="agent-live-elapsed"`,
		`id="agent-sse-health"`,
		`setSSEHealth('live')`,
		`setSSEHealth('reconnecting')`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("rendered managed-agent HTML missing %q", want)
		}
	}

	// 2. Managed-agent run_end handler MUST NOT call window.location.reload().
	agentScriptIdx := strings.Index(html, "const AGENT_STREAM_EPOCH =")
	if agentScriptIdx < 0 {
		t.Fatalf("managed agent script block not found")
	}
	agentScript := html[agentScriptIdx:]
	runEndIdx := strings.Index(agentScript, "} else if (ev.type === 'run_end') {")
	if runEndIdx < 0 {
		t.Fatalf("managed agent run_end handler not found")
	}
	runEndBlock := agentScript[runEndIdx:]
	if endScript := strings.Index(runEndBlock, "</script>"); endScript > 0 {
		runEndBlock = runEndBlock[:endScript]
	}
	if strings.Contains(runEndBlock, "window.location.reload") {
		t.Fatalf("managed agent run_end handler must not call window.location.reload(): %s", runEndBlock)
	}

	// 3. Connecting to /v1/agents/{id}/events with the rendered cursor replays ZERO stale run_end events.
	sseURL := fmt.Sprintf("%s/v1/agents/%s/events?epoch=%s&after_seq=%d",
		ts.URL, url.PathEscape(agID), url.QueryEscape(wantEpoch), gotSeq)
	sseCtx, sseCancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, sseURL, nil)
	sseReq.AddCookie(uiCookie)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET %s: %v", sseURL, err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status=%d, want 200", sseResp.StatusCode)
	}
	sc := bufio.NewScanner(sseResp.Body)
	sawInitLifecycle := false
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var ev orchestrator.AgentStreamEvent
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			continue
		}
		if ev.Type == orchestrator.StreamEventLifecycle && ev.Seq == 0 {
			sawInitLifecycle = true
			continue
		}
		if ev.Type == orchestrator.StreamEventRunEnd || ev.Type == orchestrator.StreamEventGap {
			t.Fatalf("SSE with cursor (epoch=%q after_seq=%d) unexpectedly replayed %s event: %+v",
				wantEpoch, wantSeq, ev.Type, ev)
		}
	}
	if !sawInitLifecycle {
		t.Fatalf("expected initial lifecycle snapshot event on SSE connect")
	}
}

func TestManagedAgentWebView_TaskFallbackChronologicalOrder(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, nil)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	agID := "agt_web_remote_order"
	base := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:             agID,
		Name:           "web-remote-order",
		Kind:           "worker",
		Harness:        "claude-code",
		State:          store.AgentStateIdleWarm,
		OwnerPrincipal: authz.DaemonOwner(),
	}, "", tmp, base); err != nil {
		t.Fatalf("UpsertManagedAgent: %v", err)
	}

	// Seed 4 tasks (oldest tsk_1 .. newest tsk_4) with no local session.db transcript
	// so the Web UI agent view falls back to .AgentTasks (same path as remote Mode B).
	for i := 1; i <= 4; i++ {
		ts := fmt.Sprintf("2026-12-16T03:00:0%dZ", i)
		if err := ds.UpsertTask(store.Task{
			ID:        fmt.Sprintf("tsk_web_%d", i),
			AgentID:   agID,
			Prompt:    fmt.Sprintf("WEB_PROMPT_TURN_%d", i),
			Report:    fmt.Sprintf("WEB_REPORT_TURN_%d", i),
			Status:    store.TaskStatusCompleted,
			Outcome:   "completed",
			CreatedAt: ts,
			UpdatedAt: ts,
		}); err != nil {
			t.Fatalf("UpsertTask(%d): %v", i, err)
		}
	}

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	t.Cleanup(func() { _ = apiSrv.Close() })
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	ts := httptest.NewServer(webSrv.Handler())
	t.Cleanup(ts.Close)

	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatalf("MintLoginNonce: %v", err)
	}
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	loginResp, err := noRedirect.Get(ts.URL + nonce.LoginPath)
	if err != nil || loginResp.StatusCode != http.StatusSeeOther || len(loginResp.Cookies()) == 0 {
		t.Fatalf("GET /ui/login failed: resp=%v err=%v", loginResp, err)
	}
	_ = loginResp.Body.Close()
	uiCookie := loginResp.Cookies()[0]

	// 1. Server-rendered agent view HTML must render task fallback chronologically
	// (oldest at top, newest at bottom right above composer).
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/?agent="+agID, nil)
	req.AddCookie(uiCookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /?agent=%s failed: resp=%v err=%v", agID, resp, err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	html := string(htmlBytes)

	orderedTokens := []string{
		"WEB_PROMPT_TURN_1", "WEB_REPORT_TURN_1",
		"WEB_PROMPT_TURN_2", "WEB_REPORT_TURN_2",
		"WEB_PROMPT_TURN_3", "WEB_REPORT_TURN_3",
		"WEB_PROMPT_TURN_4", "WEB_REPORT_TURN_4",
	}
	prev := -1
	for _, tok := range orderedTokens {
		idx := strings.Index(html, tok)
		if idx < 0 {
			t.Fatalf("rendered Web UI HTML missing %q", tok)
		}
		if idx <= prev {
			t.Fatalf("rendered Web UI HTML out of chronological order at %q (idx=%d <= prev=%d)", tok, idx, prev)
		}
		prev = idx
	}

	// Verify client-side Logs drawer JS also sorts tasks and events chronologically.
	for _, wantJS := range []string{"sortChronologicalTasks(data.tasks)", "sortChronologicalEvents(data.events)"} {
		if !strings.Contains(html, wantJS) {
			t.Fatalf("rendered Web UI HTML missing client-side chronological sort %q", wantJS)
		}
	}

	// 2. GET /v1/agents/{id}/logs?tail=2 through Web UI keeps the NEWEST 2 tasks in chronological order.
	logsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/agents/"+agID+"/logs?tail=2", nil)
	logsReq.AddCookie(uiCookie)
	logsRespHTTP, err := http.DefaultClient.Do(logsReq)
	if err != nil || logsRespHTTP.StatusCode != http.StatusOK {
		t.Fatalf("GET /logs?tail=2 failed: resp=%v err=%v", logsRespHTTP, err)
	}
	var logsResp api.AgentLogsResponse
	if err := json.NewDecoder(logsRespHTTP.Body).Decode(&logsResp); err != nil {
		_ = logsRespHTTP.Body.Close()
		t.Fatalf("decode /logs: %v", err)
	}
	_ = logsRespHTTP.Body.Close()
	if len(logsResp.Tasks) != 2 || logsResp.Tasks[0].ID != "tsk_web_3" || logsResp.Tasks[1].ID != "tsk_web_4" {
		t.Fatalf("GET /logs?tail=2 tasks = %+v, want [tsk_web_3, tsk_web_4]", logsResp.Tasks)
	}
}
