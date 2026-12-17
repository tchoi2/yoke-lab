//go:build linux

package wsd_test

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/wsd"
)

const (
	jailProbeSubcmd     = "__wsd-jail-probe"
	harnessWaitMaxIters = 600 // 600 * 0.05s = 30s bounded wait
)

func TestMain(m *testing.M) {
	bwrap.MaybeRunJailExec()
	wsd.MaybeRunWSD()
	if len(os.Args) > 1 && os.Args[1] == jailProbeSubcmd {
		os.Exit(runInJailSecurityProbe(os.Args[2:]))
	}
	os.Exit(m.Run())
}

type inJailProbeReport struct {
	ForgedApprovalStatus  int      `json:"forged_approval_status"`
	CrossSessionStatus    int      `json:"cross_session_status"`
	ReadOtherSessStatus   int      `json:"read_other_sess_status"`
	HostAPISockENOENT     bool     `json:"host_api_sock_enoent"`
	HostConfigDirENOENT   bool     `json:"host_config_dir_enoent"`
	LeakedControlPlaneEnv []string `json:"leaked_control_plane_env,omitempty"`
	IngestSocketEnv       string   `json:"ingest_socket_env"`
	HasWSDTokenEnv        bool     `json:"has_wsd_token_env"`
}

func runInJailSecurityProbe(args []string) int {
	fs := flag.NewFlagSet(jailProbeSubcmd, flag.ContinueOnError)
	ingestSock := fs.String("ingest-sock", sandbox.InJailIngestSocket, "")
	nonce := fs.String("nonce", "", "")
	otherSession := fs.String("other-session", "", "")
	hostAPISock := fs.String("host-api-sock", "", "")
	hostCfgPath := fs.String("host-cfg-path", "", "")
	outFile := fs.String("out", "", "")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "probe parse: %v\n", err)
		return 2
	}

	tok := strings.TrimSpace(os.Getenv(wsd.EnvToken))
	cli := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", *ingestSock)
			},
		},
		Timeout: 5 * time.Second,
	}

	doReq := func(method, reqPath, body string) int {
		req, err := http.NewRequest(method, "http://c9.local"+reqPath, strings.NewReader(body))
		if err != nil {
			return -1
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := cli.Do(req)
		if err != nil {
			return -2
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	rep := inJailProbeReport{
		ForgedApprovalStatus: doReq(http.MethodPost, "/v1/approvals/"+*nonce, `{"decision":"allow"}`),
		CrossSessionStatus:   doReq(http.MethodPost, "/v1/c9/sessions/"+*otherSession+"/events", `{"events":[{"seq":1,"type":"hook.Hijack"}]}`),
		ReadOtherSessStatus:  doReq(http.MethodGet, "/v1/sessions/"+*otherSession, ""),
		IngestSocketEnv:      os.Getenv(wsd.EnvIngestSocket),
		HasWSDTokenEnv:       tok != "",
	}

	_, apiErr := os.Stat(*hostAPISock)
	rep.HostAPISockENOENT = errors.Is(apiErr, os.ErrNotExist)
	_, cfgErr := os.Stat(*hostCfgPath)
	rep.HostConfigDirENOENT = errors.Is(cfgErr, os.ErrNotExist)

	// Inspect /proc/self/environ to prove zero control-plane env vars exist inside the jail.
	if rawEnv, err := os.ReadFile("/proc/self/environ"); err == nil {
		envMap := make(map[string]string)
		for _, entry := range strings.Split(string(rawEnv), "\x00") {
			if k, v, ok := strings.Cut(entry, "="); ok {
				envMap[k] = v
			}
		}
		for _, forbidden := range []string{"YOKE_SOCKET", "YOKE_AUTH_TOKEN", "YOKE_TOKEN", "YOKE_CONFIG", "YOKE_HOME", "YOKE_DATA_DIR", "YOKE_SERVER"} {
			if _, present := envMap[forbidden]; present {
				rep.LeakedControlPlaneEnv = append(rep.LeakedControlPlaneEnv, forbidden)
			}
		}
	}

	raw, err := json.Marshal(rep)
	if err != nil {
		fmt.Fprintf(os.Stderr, "probe marshal: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*outFile, raw, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "probe write: %v\n", err)
		return 1
	}
	return 0
}

type liveNoopProv struct{}

func (liveNoopProv) ContextWindow(string) int { return 1_048_576 }
func (liveNoopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func TestWSDRealKernelJailedLiveProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	prov := bwrap.NewProvider()
	prereqs := prov.Prerequisites(ctx)
	if !prereqs.Supported {
		msg := "host lacks Linux I2 prerequisites for real-kernel wsd live proof: " + prereqs.Detail
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}

	// Short /tmp root so AF_UNIX sun_path stays well under 108 bytes.
	rootDir, err := os.MkdirTemp("", "yoke-wsd-jail-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rootDir) })

	hostDataDir := filepath.Join(rootDir, "host-data")
	hostCfgDir := filepath.Join(rootDir, "host-home", ".config", "yoke")
	hostCfgFile := filepath.Join(hostCfgDir, "config.toml")
	hostRunDir := filepath.Join(rootDir, "host-run")
	apiSock := filepath.Join(hostRunDir, "api.sock")
	ingestSock := filepath.Join(hostRunDir, "ingest.sock")

	wsDir := filepath.Join(rootDir, "ws")
	isoHome := filepath.Join(rootDir, "iso-home")
	for _, d := range []string{hostDataDir, hostCfgDir, hostRunDir, wsDir, isoHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(hostCfgFile, []byte("auth_token = \"host-super-secret\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant ambient host control-plane env vars to verify bwrap --clearenv keeps them out of the jail.
	t.Setenv("YOKE_SOCKET", apiSock)
	t.Setenv("YOKE_AUTH_TOKEN", "host-super-secret")
	t.Setenv("YOKE_CONFIG", hostCfgFile)
	t.Setenv("YOKE_HOME", hostDataDir)

	cfg := config.Default()
	cfg.DataDir = hostDataDir
	cfg.SocketPath = apiSock
	cfg.IngestSocketPath = ingestSock
	cfg.AuthToken = "host-super-secret"
	cfg.Normalize()

	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = dstore.Close() })

	mgr, err := sessionmanager.New(cfg, dstore, liveNoopProv{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	const (
		sessionID = "ses-jailed"
		agentID   = "agt-jailed"
		otherSess = "ses-other"
		wsID      = "ws-jailed"
	)

	// Create session so session.db exists, and register a supervised Active agent + pending approval.
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    sessionID,
		Title: "Jailed WSD Session",
		Cwd:   wsDir,
	}, false); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    otherSess,
		Title: "Other Session",
		Cwd:   wsDir,
	}, false); err != nil {
		t.Fatalf("CreateSession(other): %v", err)
	}

	now := time.Now().UTC()
	lease, err := dstore.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:wsd-live-proof", "orchestrator", time.Hour, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	if err := dstore.UpsertManagedAgent(store.Agent{
		ID:      agentID,
		Name:    "jailed-worker",
		Kind:    "worker",
		Harness: "claude-code",
		State:   store.AgentStateActive,
	}, "", wsDir, now); err != nil {
		t.Fatalf("UpsertManagedAgent: %v", err)
	}
	// Mint a real pending approval on a sibling agent so agentID stays Active (unblocked)
	// AND we verify a pending approval cannot be resolved by the jailed wsd token!
	if err := dstore.UpsertManagedAgent(store.Agent{
		ID:      "agt-approval-target",
		Name:    "approval-target",
		Kind:    "worker",
		Harness: "claude-code",
		State:   store.AgentStateActive,
	}, "", wsDir, now); err != nil {
		t.Fatalf("UpsertManagedAgent(target): %v", err)
	}
	app, err := dstore.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID:          "agt-approval-target",
		AdapterRequestID: "req-live-proof",
		Kind:             "approval",
		Summary:          "Allow sensitive command?",
		MintApproval:     true,
	}, now)
	if err != nil {
		t.Fatalf("RecordAgentBlocked: %v", err)
	}
	pendingNonce := app.Nonce

	// Start control-plane api.sock on the host (MUST stay invisible inside the jail!).
	apiSrv := api.NewServer(mgr, apiSock)
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatalf("apiSrv.StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = apiSrv.Close() })

	// Start dedicated Zone 1 C9 ingest-only UDS server on ingest.sock.
	var (
		seenMu     sync.Mutex
		seenEvents []adapter.Event
	)
	ingestTokens := c9ingest.NewTokenRegistry()
	ingestSrv := c9ingest.NewServer(c9ingest.Config{
		SocketPath:             ingestSock,
		ControlPlaneSocketPath: apiSock,
		Tokens:                 ingestTokens,
		Recorder: c9ingest.EventRecorderFunc(func(_ context.Context, ev adapter.Event) error {
			seenMu.Lock()
			seenEvents = append(seenEvents, ev)
			seenMu.Unlock()
			return mgr.RecordUntrustedTrajectoryEvent(ev)
		}),
	})
	if err := ingestSrv.StartUnixSocket(); err != nil {
		t.Fatalf("ingestSrv.StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = ingestSrv.Close() })
	apiSrv.SetIngestTokenChecker(ingestTokens.IsKnownToken)

	// Mint per-workspace ingest-only token bound strictly to (wsID, sessionID, agentID).
	ingestTok, err := ingestTokens.Issue(wsID, sessionID, agentID)
	if err != nil {
		t.Fatalf("Issue ingest token: %v", err)
	}

	// Write in-jail script that launches wsd + sibling harness inside the SAME bwrap I2 jail.
	step2Trigger := filepath.Join(wsDir, "step2.trigger")
	wsdKilledFlag := filepath.Join(wsDir, "wsd_killed.done")
	harnessAliveLog := filepath.Join(wsDir, "harness.alive")
	harnessStop := filepath.Join(wsDir, "harness.stop")
	harnessCleanExit := filepath.Join(wsDir, "harness.clean_exit")
	probeOut := filepath.Join(wsDir, "probe_result.json")
	scriptPath := filepath.Join(wsDir, "run_proof.sh")

	script := fmt.Sprintf(`#!/bin/sh
set -eu

# Every failed check names itself on stderr so the proof can never exit non-zero silently.
fail() { printf 'run_proof: FAIL: %%s\n' "$*" >&2; exit 1; }

# 1. Start Zone 3 wsd relay inside the same jail using the read-only mounted binary.
/run/yoke/jail-exec %s run \
  --ingest-socket "$YOKE_WSD_INGEST_SOCKET" \
  --session "$YOKE_WSD_SESSION_ID" \
  --hook-socket /tmp/wsd/wsd-hook.sock \
  --outbox /tmp/wsd-outbox.ndjson \
  --flush-interval 20ms \
  --keepalive 50ms \
  --ready-file /tmp/wsd.ready &
WSD_PID=$!

# 2. Start a sibling harness process inside the same jail.
(
  i=0
  while [ ! -f "%s" ] && [ "$i" -lt %d ]; do
    i=$((i + 1))
    printf 'tick=%%d\n' "$i" >> "%s"
    sleep 0.05
  done
  [ -f "%s" ] || { printf 'run_proof: FAIL: harness hit its tick cap before stop\n' >&2; exit 1; }
  printf 'clean_exit\n' > "%s"
) &
HARNESS_PID=$!

# Wait for wsd hook socket to come up.
tries=0
while [ ! -f /tmp/wsd.ready ] && [ "$tries" -lt 200 ]; do
  tries=$((tries + 1))
  sleep 0.02
done
[ -f /tmp/wsd.ready ] || fail "wsd never wrote /tmp/wsd.ready"

# 3. Relay two C9 events, including one adversarially claiming trusted=true.
/run/yoke/jail-exec %s emit \
  --hook-socket /tmp/wsd/wsd-hook.sock \
  --type hook.PreToolUse \
  --harness claude-code \
  --trusted=true \
  --payload '{"tool":"bash","cmd":"uname -a"}'

/run/yoke/jail-exec %s emit \
  --hook-socket /tmp/wsd/wsd-hook.sock \
  --type hook.PostToolUse \
  --harness claude-code \
  --payload '{"tool":"bash","exit":0}'

# Wait for host test to confirm Zone 1 received events + keepalive before SIGKILL step.
tries=0
while [ ! -f "%s" ] && [ "$tries" -lt 300 ]; do
  tries=$((tries + 1))
  sleep 0.05
done
[ -f "%s" ] || fail "host never released step 2"

# 4. SIGKILL wsd inside the jail; verify sibling harness stays alive and keeps ticking!
kill -9 "$WSD_PID" 2>/dev/null || true
wait "$WSD_PID" 2>/dev/null || true

before_ticks=$(wc -l < "%s")
# Progress is awaited as a condition, not sampled in a fixed window: on a heavily
# loaded host the sibling can legitimately miss a short window without being broken.
tries=0
after_ticks=$before_ticks
while [ "$after_ticks" -le "$before_ticks" ] && [ "$tries" -lt 600 ]; do
  kill -0 "$HARNESS_PID" 2>/dev/null || fail "sibling harness died after wsd SIGKILL (ticks=$after_ticks)"
  tries=$((tries + 1))
  sleep 0.05
  after_ticks=$(wc -l < "%s")
done
[ "$after_ticks" -gt "$before_ticks" ] || fail "sibling harness stopped ticking after wsd SIGKILL (before=$before_ticks after=$after_ticks)"
printf 'alive_after_wsd_kill=1 before=%%s after=%%s\n' "$before_ticks" "$after_ticks" > "%s"

# 5. Run adversarial in-jail probes (forged approval, cross-session, host api.sock/config visibility, env hygiene).
/run/yoke/jail-exec %s \
  --ingest-sock "$YOKE_WSD_INGEST_SOCKET" \
  --nonce %q \
  --other-session %q \
  --host-api-sock %q \
  --host-cfg-path %q \
  --out %q

# 6. Stop sibling harness cleanly and wait for exit 0.
touch "%s"
wait "$HARNESS_PID"
`,
		wsd.Subcommand,
		harnessStop,
		harnessWaitMaxIters,
		harnessAliveLog,
		harnessStop,
		harnessCleanExit,
		wsd.Subcommand,
		wsd.Subcommand,
		step2Trigger,
		step2Trigger,
		harnessAliveLog,
		harnessAliveLog,
		wsdKilledFlag,
		jailProbeSubcmd,
		pendingNonce,
		otherSess,
		apiSock,
		hostCfgFile,
		probeOut,
		harnessStop,
	)
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	launchSpec := sandbox.LaunchSpec{
		WorkDir:      wsDir,
		HomeDir:      isoHome,
		PrivateTmp:   true,
		MinIsolation: "I2",
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			IngestSocket:      ingestSock,
		},
		Seccomp: sandbox.SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
		},
		Env: map[string]string{
			"PATH":              "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME":              isoHome,
			"TMPDIR":            "/tmp",
			"LANG":              "C.UTF-8",
			wsd.EnvIngestSocket: sandbox.InJailIngestSocket,
			wsd.EnvToken:        ingestTok,
			wsd.EnvSessionID:    sessionID,
		},
	}

	h, err := prov.Launch(ctx, launchSpec, []string{"/bin/sh", scriptPath})
	if err != nil {
		t.Fatalf("bwrap.Provider.Launch: %v", err)
	}
	t.Cleanup(func() { _ = h.Terminate(context.Background()) })

	// Property 1: Wait for Zone 1 to receive both relayed events + keepalive from jailed wsd.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		seenMu.Lock()
		n := len(seenEvents)
		seenMu.Unlock()
		if n >= 2 && ingestSrv.Stats().Keepalives >= 1 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	seenMu.Lock()
	gotEvents := append([]adapter.Event(nil), seenEvents...)
	seenMu.Unlock()
	if len(gotEvents) != 2 {
		res, _ := h.Wait(ctx)
		t.Fatalf("expected 2 C9 events from jailed wsd, got %d (keepalives=%d, exit=%d stderr=%q)",
			len(gotEvents), ingestSrv.Stats().Keepalives, res.ExitCode, res.Stderr)
	}
	for i, ev := range gotEvents {
		if ev.Trusted {
			t.Fatalf("SECURITY VIOLATION: event[%d] recorded with Trusted=true: %+v", i, ev)
		}
		if ev.Layer != adapter.LayerHarness || ev.SessionID != sessionID || ev.AgentID != agentID {
			t.Fatalf("event[%d] binding/layer mismatch: %+v", i, ev)
		}
	}

	// Verify persisted trajectory_events in session.db ALSO store trusted=false and layer=harness!
	storedEvs, err := mgr.ListTrajectoryEvents(sessionID, string(store.LayerHarness), 0, 20)
	if err != nil {
		t.Fatalf("ListTrajectoryEvents: %v", err)
	}
	if len(storedEvs) < 2 {
		t.Fatalf("expected >=2 stored harness trajectory_events in session.db, got %d", len(storedEvs))
	}
	for i, tev := range storedEvs {
		if tev.Trusted {
			t.Fatalf("SECURITY VIOLATION: session.db trajectory_events[%d] has Trusted=true: %+v", i, tev)
		}
		if tev.Layer != store.LayerHarness || tev.SessionID != sessionID || tev.AgentID != agentID {
			t.Fatalf("stored trajectory_events[%d] mismatch: %+v", i, tev)
		}
	}

	// Trigger step 2 (SIGKILL wsd + verify sibling harness survives + run in-jail adversarial probes).
	if err := os.WriteFile(step2Trigger, []byte("go\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Wait for the jailed script to finish completely.
	res, err := h.Wait(ctx)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("jailed proof script failed: exit=%d err=%v\nstdout=%s\nstderr=%s", res.ExitCode, err, res.Stdout, res.Stderr)
	}

	// Property 2: Sibling harness survived SIGKILL of wsd AND Zone 1 agent state stayed Active!
	if _, err := os.Stat(wsdKilledFlag); err != nil {
		t.Fatalf("missing wsd_killed.done marker: %v", err)
	}
	if _, err := os.Stat(harnessCleanExit); err != nil {
		t.Fatalf("sibling harness did not complete cleanly after wsd SIGKILL: %v", err)
	}
	agtAfter, err := dstore.GetAgent(agentID)
	if err != nil {
		t.Fatalf("GetAgent after wsd SIGKILL: %v", err)
	}
	if agtAfter.State != store.AgentStateActive {
		t.Fatalf("Zone 1 supervised agent state changed after wsd SIGKILL: got %q want %q", agtAfter.State, store.AgentStateActive)
	}

	// Properties 3 & 4: Verify in-jail probe results + unresolved approval in daemon.db.
	rawProbe, err := os.ReadFile(probeOut)
	if err != nil {
		t.Fatalf("read probe_result.json: %v", err)
	}
	var rep inJailProbeReport
	if err := json.Unmarshal(rawProbe, &rep); err != nil {
		t.Fatalf("unmarshal probe_result.json: %v", err)
	}

	if rep.ForgedApprovalStatus != http.StatusForbidden {
		t.Fatalf("in-jail forged approval status=%d want 403 Forbidden (report=%+v)", rep.ForgedApprovalStatus, rep)
	}
	if rep.CrossSessionStatus != http.StatusForbidden {
		t.Fatalf("in-jail cross-session ingest status=%d want 403 Forbidden (report=%+v)", rep.CrossSessionStatus, rep)
	}
	if rep.ReadOtherSessStatus != http.StatusForbidden {
		t.Fatalf("in-jail read other session status=%d want 403 Forbidden (report=%+v)", rep.ReadOtherSessStatus, rep)
	}
	if !rep.HostAPISockENOENT {
		t.Fatalf("SECURITY VIOLATION: host api.sock was visible inside the jail (report=%+v)", rep)
	}
	if !rep.HostConfigDirENOENT {
		t.Fatalf("SECURITY VIOLATION: host ~/.config/yoke was visible inside the jail (report=%+v)", rep)
	}
	if len(rep.LeakedControlPlaneEnv) > 0 {
		t.Fatalf("SECURITY VIOLATION: control-plane env leaked into jail: %v", rep.LeakedControlPlaneEnv)
	}
	if rep.IngestSocketEnv != sandbox.InJailIngestSocket || !rep.HasWSDTokenEnv {
		t.Fatalf("expected Zone 3 WSD env vars inside jail, got %+v", rep)
	}

	// Confirm the pending approval in Zone 1 daemon.db is STILL unresolved!
	appAfter, err := dstore.GetApproval(pendingNonce)
	if err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	if appAfter.ResolvedAt != "" || appAfter.Decision != "" {
		t.Fatalf("SECURITY VIOLATION: pending approval was mutated by jailed probe: %+v", appAfter)
	}
}
