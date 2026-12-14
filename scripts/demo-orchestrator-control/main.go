package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/tools"
	"github.com/tchoi2/yoke/internal/web"
)

type noopProv struct{}

func (noopProv) ContextWindow(string) int { return 1_048_576 }
func (noopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

type demoAdapter struct {
	harnessID string
	steer     bool

	mu         sync.Mutex
	policies   map[string][]adapter.PolicyProfile
	runs       map[string]int
	deliveries []adapter.DeliverReq
	perms      []adapter.PermissionDecision
	interrupts []string
	cancels    []string
	terminates []string
	sleeps     []string
	onRun      func(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error)
}

func newDemoAdapter(id string, steer bool) *demoAdapter {
	return &demoAdapter{
		harnessID: id, steer: steer,
		policies: make(map[string][]adapter.PolicyProfile),
		runs:     make(map[string]int),
	}
}

func (d *demoAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID: d.harnessID, LoopLocation: adapter.LoopLocationWorkspace,
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at": adapter.SlotNative, "output_cap": adapter.SlotNative,
			"report_cap": adapter.SlotNative, "tool_allowlist": adapter.SlotNative, "model_override": adapter.SlotNative,
		},
		Capabilities: adapter.Capabilities{Steer: d.steer, Interrupt: true, PermissionSTDIO: true},
	}
}
func (d *demoAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	d.mu.Lock()
	d.policies[req.AgentID] = append(d.policies[req.AgentID], req.Policy)
	d.mu.Unlock()
	return adapter.StartOrWakeResp{NativeSessionID: "ns_" + req.AgentID, SessionKey: d.harnessID + ":" + req.AgentID}, nil
}
func (d *demoAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	d.mu.Lock()
	d.runs[req.AgentID]++
	fn := d.onRun
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, sink)
	}
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
}
func (d *demoAdapter) Deliver(_ context.Context, req adapter.DeliverReq) error {
	d.mu.Lock()
	d.deliveries = append(d.deliveries, req)
	d.mu.Unlock()
	return nil
}
func (d *demoAdapter) Interrupt(_ context.Context, id string, _ int) error {
	d.mu.Lock()
	d.interrupts = append(d.interrupts, id)
	d.mu.Unlock()
	return nil
}
func (d *demoAdapter) CancelTask(_ context.Context, id, tid string) error {
	d.mu.Lock()
	d.cancels = append(d.cancels, id+":"+tid)
	d.mu.Unlock()
	return nil
}
func (d *demoAdapter) Terminate(_ context.Context, id string) error {
	d.mu.Lock()
	d.terminates = append(d.terminates, id)
	d.mu.Unlock()
	return nil
}
func (d *demoAdapter) RespondPermission(_ context.Context, dec adapter.PermissionDecision) error {
	d.mu.Lock()
	d.perms = append(d.perms, dec)
	d.mu.Unlock()
	return nil
}
func (d *demoAdapter) Sleep(_ context.Context, id string) error {
	d.mu.Lock()
	d.sleeps = append(d.sleeps, id)
	d.mu.Unlock()
	return nil
}
func (d *demoAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error { return nil }
func (d *demoAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}

func must(err error, msg string) {
	if err != nil {
		log.Fatalf("%s: %v", msg, err)
	}
}

func waitUntil(timeout time.Duration, desc string, cond func() bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	log.Fatalf("timed out waiting for %s", desc)
}

func doJSON(method, url string, body any, bearer string) *http.Response {
	var buf bytes.Buffer
	if body != nil {
		must(json.NewEncoder(&buf).Encode(body), "encode json")
	}
	req, err := http.NewRequest(method, url, &buf)
	must(err, "new request")
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	must(err, "http do")
	return resp
}

func main() {
	root := flag.String("root", "", "isolated temp workspace root")
	yokeBin := flag.String("yoke-bin", "", "path to compiled yoke binary")
	flag.Parse()
	if *root == "" || *yokeBin == "" {
		log.Fatal("--root and --yoke-bin are required")
	}

	fmt.Println("=== M2 Phase 2 Slice P2-2 + S1: Orchestrator Control, Guardrails & Approval Integrity Live Demo ===")
	demo1StickySpecPinAcrossRestart(filepath.Join(*root, "s1"))
	demo2GuardrailsAndCarvedBudgetReturn(filepath.Join(*root, "s2"))
	demo3ControlVerbsAndSteerFallback(filepath.Join(*root, "s3"))
	demo4ApprovalsCLIAndSingleRoute(filepath.Join(*root, "s4"), *yokeBin)
	demo5TCPBearerApprovalGuard(filepath.Join(*root, "s5"))
	demo6BlockedRoutingThroughOutbox(filepath.Join(*root, "s6"))
	demo7S1ApprovalIntegrityAndSelfApproveBlocked(filepath.Join(*root, "s7"), *yokeBin)
	fmt.Println("=== ALL 7 P2-2 + S1 ORCHESTRATOR CONTROL SCENARIOS PASSED ===")
}

func demo1StickySpecPinAcrossRestart(dir string) {
	specsDir := filepath.Join(dir, "specs")
	must(os.MkdirAll(specsDir, 0o755), "mkdir specs")
	specFile := filepath.Join(specsDir, "auditor.toml")
	v1 := "api_version = \"fabric.yoke/v1\"\nkind = \"AgentSpec\"\n[metadata]\nname = \"auditor\"\n[execution]\nharnesses = [\"yoke-native\"]\ndefault_model = \"model-v1\"\nmin_isolation = \"I0\"\nmay_spawn = false\n[payload]\npermission_mode = \"plan\"\n[payload.tools]\nallow = [\"read\"]\ndeny = [\"bash\"]\n"
	must(os.WriteFile(specFile, []byte(v1), 0o600), "write v1")

	dbPath := filepath.Join(dir, "daemon.db")
	ds1, err := store.OpenDaemonStore(dbPath)
	must(err, "open ds1")
	idx1, err := spec.NewIndexWithBlobStore(specsDir, ds1)
	must(err, "idx1")
	adp1 := newDemoAdapter("yoke-native", true)
	o1, err := orchestrator.New(orchestrator.Config{
		Store: ds1, Driver: orchestrator.NewLocalPlacementDriver(ds1, dir, adp1),
		SpecIndex: idx1, RuntimeIsolation: "I1",
		Leader: orchestrator.LeaderConfig{InstanceID: "s1-1", LeaseTTL: time.Hour},
	})
	must(err, "new o1")
	_, err = o1.Leader().TryAcquire(time.Now().UTC())
	must(err, "acquire o1")
	res, err := o1.SpawnManagedAgent(context.Background(), orchestrator.SpawnRequest{ID: "aud-1", SpecRef: "auditor", Harness: "yoke-native", WorkDir: dir})
	must(err, "spawn aud-1")
	o1.Stop()
	must(ds1.Close(), "close ds1")

	// Overwrite disk spec to v2 and restart with brand-new store/index/orchestrator.
	v2 := strings.ReplaceAll(strings.ReplaceAll(v1, "model-v1", "model-v2"), `deny = ["bash"]`, `deny = []`)
	must(os.WriteFile(specFile, []byte(v2), 0o600), "write v2")
	ds2, err := store.OpenDaemonStore(dbPath)
	must(err, "open ds2")
	defer ds2.Close()
	idx2, err := spec.NewIndexWithBlobStore(specsDir, ds2)
	must(err, "idx2")
	adp2 := newDemoAdapter("yoke-native", true)
	o2, err := orchestrator.New(orchestrator.Config{
		Store: ds2, Driver: orchestrator.NewLocalPlacementDriver(ds2, dir, adp2),
		SpecIndex: idx2, RuntimeIsolation: "I1", TickInterval: 20 * time.Millisecond,
		Leader: orchestrator.LeaderConfig{InstanceID: "s1-2", LeaseTTL: time.Hour},
	})
	must(err, "new o2")
	o2.Start(context.Background())
	defer o2.Stop()
	waitUntil(2*time.Second, "o2 leader", o2.IsLeader)
	_, err = o2.Wake(context.Background(), orchestrator.WakeRequest{AgentID: "aud-1", Body: "audit"})
	must(err, "wake aud-1")
	waitUntil(2*time.Second, "aud-1 run", func() bool { adp2.mu.Lock(); defer adp2.mu.Unlock(); return adp2.runs["aud-1"] == 1 })
	adp2.mu.Lock()
	pol := adp2.policies["aud-1"][0]
	adp2.mu.Unlock()
	if pol.Model != "model-v1" || !slices.Contains(pol.DisallowedTools, "bash") {
		log.Fatalf("sticky pin failed: got model=%q deny=%v", pol.Model, pol.DisallowedTools)
	}
	fmt.Printf("[PASS 1/7] Sticky 64-hex spec_pin: spawned with plain name 'auditor' -> pinned %s; after disk v2 edit + restart, resume compiled v1 policy (model=%s deny=%v)\n",
		res.SpecPin[:26]+"...", pol.Model, pol.DisallowedTools)
}

func demo2GuardrailsAndCarvedBudgetReturn(dir string) {
	specsDir := filepath.Join(dir, "specs")
	must(os.MkdirAll(specsDir, 0o755), "mkdir specs")
	leadSpec := "api_version = \"fabric.yoke/v1\"\nkind = \"AgentSpec\"\n[metadata]\nname = \"lead\"\n[execution]\nharnesses = [\"yoke-native\"]\nmin_isolation = \"I0\"\nmay_spawn = true\nmax_depth = 4\n[execution.max_fanout]\nactive = 2\ntotal = 10\n[execution.budget]\nusd_per_task = 20.0\ncarve_from_parent = true\n"
	must(os.WriteFile(filepath.Join(specsDir, "lead.toml"), []byte(leadSpec), 0o600), "write lead")

	cfg := config.Default()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.SpecsDir = specsDir
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	must(err, "open ds")
	defer ds.Close()
	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	must(err, "mgr")
	defer mgr.Close()
	adp := newDemoAdapter("yoke-native", true)
	orch, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, dir, adp),
		SpecIndex: mgr.SpecIndex(), Descriptors: mgr.DescriptorCatalog(),
		RuntimeIsolation: "I1", MaxSpawnsPerMin: 3, TickInterval: 20 * time.Millisecond,
		Leader: orchestrator.LeaderConfig{InstanceID: "s2", LeaseTTL: time.Hour},
	})
	must(err, "orch")
	orch.Start(context.Background())
	defer orch.Stop()
	waitUntil(2*time.Second, "s2 leader", orch.IsLeader)

	srv := api.NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cli := api.NewRemoteClient(ts.URL, "")
	ctx := context.Background()

	_, err = cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{SpecRef: "lead", RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "gp", Harness: "yoke-native"}})
	must(err, "spawn gp")
	_, err = cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{SpecRef: "lead", BudgetUSD: 10, RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "p", Harness: "yoke-native", ParentID: "gp"}})
	must(err, "spawn p")
	_, err = cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{SpecRef: "scout", BudgetUSD: 4, RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "c", Harness: "yoke-native", ParentID: "p"}})
	must(err, "spawn c")

	rForb := doJSON(http.MethodPost, ts.URL+"/v1/agents", map[string]any{"managed": true, "id": "bad-sc", "spec_ref": "scout", "parent_id": "c", "harness": "yoke-native"}, "")
	_ = rForb.Body.Close()
	rBud := doJSON(http.MethodPost, ts.URL+"/v1/agents", map[string]any{"managed": true, "id": "bad-bud", "spec_ref": "scout", "parent_id": "p", "harness": "yoke-native", "budget_usd": 9}, "")
	_ = rBud.Body.Close()
	_, err = cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{SpecRef: "scout", BudgetUSD: 1, RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "c2", Harness: "yoke-native", ParentID: "p"}})
	must(err, "spawn c2")
	rRate := doJSON(http.MethodPost, ts.URL+"/v1/agents", map[string]any{"managed": true, "id": "bad-rate", "spec_ref": "scout", "parent_id": "gp", "harness": "yoke-native", "budget_usd": 1}, "")
	_ = rRate.Body.Close()

	// Record partial spend ($1.50 on c, $2.00 on p), then cascade retire p -> gp allocated MUST become $3.50!
	fence, _ := orch.Leader().Fence()
	must(ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{AgentID: "p", State: store.AgentStateIdleWarm, DeltaCostUSD: 2.0}, time.Now().UTC()), "cost p")
	must(ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{AgentID: "c", State: store.AgentStateIdleWarm, DeltaCostUSD: 1.5}, time.Now().UTC()), "cost c")
	_, err = cli.RetireAgent(ctx, "p", store.RetireCascade)
	must(err, "cascade retire p")
	gpAfter, _ := ds.GetAgent("gp")
	if rForb.StatusCode != 403 || rBud.StatusCode != 422 || rRate.StatusCode != 429 || math.Abs(gpAfter.AllocatedChildBudgetUSD-3.5) > 1e-6 {
		log.Fatalf("guardrail/budget mismatch: forb=%d bud=%d rate=%d gpAlloc=%v", rForb.StatusCode, rBud.StatusCode, rRate.StatusCode, gpAfter.AllocatedChildBudgetUSD)
	}
	fmt.Printf("[PASS 2/7] Fenced spawn guardrails & bottom-up budget return: may_spawn=false->%d, carved budget->%d, rate limit->%d; cascade retire returned unspent budget cleanly (gp allocated=$%.2f == $2.00+$1.50 spend)\n",
		rForb.StatusCode, rBud.StatusCode, rRate.StatusCode, gpAfter.AllocatedChildBudgetUSD)
}

func demo3ControlVerbsAndSteerFallback(dir string) {
	cfg := config.Default()
	cfg.DataDir = filepath.Join(dir, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	must(err, "open ds")
	defer ds.Close()
	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	must(err, "mgr")
	defer mgr.Close()

	steerAdp := newDemoAdapter("yoke-native", true)
	noSteerAdp := newDemoAdapter("opencode", false)
	started := make(chan string, 4)
	release := make(chan struct{})
	runFn := func(ctx context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
		started <- req.AgentID
		select {
		case <-release:
		case <-ctx.Done():
			return adapter.TaskOutcome{Status: adapter.TaskCanceled}, ctx.Err()
		}
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
	}
	steerAdp.onRun, noSteerAdp.onRun = runFn, runFn
	_ = mgr.DescriptorCatalog().Register(steerAdp.Descriptor())
	_ = mgr.DescriptorCatalog().Register(noSteerAdp.Descriptor())

	orch, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, dir, steerAdp, noSteerAdp),
		SpecIndex: mgr.SpecIndex(), Descriptors: mgr.DescriptorCatalog(),
		RuntimeIsolation: "I1", TickInterval: 20 * time.Millisecond,
		Leader: orchestrator.LeaderConfig{InstanceID: "s3", LeaseTTL: time.Hour},
	})
	must(err, "orch")
	orch.Start(context.Background())
	defer orch.Stop()
	waitUntil(2*time.Second, "s3 leader", orch.IsLeader)

	srv := api.NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cli := api.NewRemoteClient(ts.URL, "")
	ctx := context.Background()

	_, err = cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{SpecRef: "coordinator", Prompt: "run", RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "a-steer", Harness: "yoke-native"}})
	must(err, "spawn a-steer")
	_, err = cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{SpecRef: "coordinator", Prompt: "run", RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "a-nosteer", Harness: "opencode"}})
	must(err, "spawn a-nosteer")
	seen := map[string]bool{}
	for len(seen) < 2 {
		seen[<-started] = true
	}

	s1, err := cli.SteerAgent(ctx, "a-steer", "human", "pivot", "k1")
	must(err, "steer active")
	s2, err := cli.SteerAgent(ctx, "a-nosteer", "human", "fallback", "k2")
	must(err, "steer fallback")
	must(cli.InterruptAgent(ctx, "a-steer", 1), "interrupt")
	must(ds.UpsertTask(store.Task{ID: "tsk-demo", AgentID: "a-steer", Status: store.TaskStatusRunning, Prompt: "demo"}), "upsert task")
	ct, err := cli.CancelTask(ctx, "tsk-demo")
	must(err, "cancel task")
	close(release)
	must(cli.TerminateAgent(ctx, "a-steer"), "terminate")
	if s1.EffectiveMode != "steer" || !s1.DeliveredMidTurn || s2.EffectiveMode != "follow_up" || s2.DeliveredMidTurn || ct.Status != store.TaskStatusCanceled {
		log.Fatalf("C5 control mismatch: s1=%+v s2=%+v task=%+v", s1, s2, ct)
	}
	fmt.Printf("[PASS 3/7] C5 control verbs & steer fallback: steer-capable->effective_mode=%s(mid_turn=%v), non-steer->effective_mode=%s(mid_turn=%v), interrupt/cancel(%s)/terminate OK\n",
		s1.EffectiveMode, s1.DeliveredMidTurn, s2.EffectiveMode, s2.DeliveredMidTurn, ct.Status)
}

func demo4ApprovalsCLIAndSingleRoute(dir, yokeBin string) {
	cfg := config.Default()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.SocketPath = filepath.Join(dir, "api.sock")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	must(err, "open ds")
	defer ds.Close()
	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	must(err, "mgr")
	defer mgr.Close()
	adp := newDemoAdapter("yoke-native", true)
	orch, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, dir, adp),
		SpecIndex: mgr.SpecIndex(), Descriptors: mgr.DescriptorCatalog(),
		Leader: orchestrator.LeaderConfig{InstanceID: "s4", LeaseTTL: time.Hour},
	})
	must(err, "orch")
	_, err = orch.Leader().TryAcquire(time.Now().UTC())
	must(err, "acquire s4")
	defer orch.Stop()

	srv := api.NewServer(mgr, cfg.SocketPath)
	srv.SetOrchestrator(orch)
	must(srv.StartUnixSocket(), "start unix sock")
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	now := time.Now().UTC()
	must(ds.UpsertManagedAgent(store.Agent{ID: "agt-cli", Name: "cli", Kind: "worker", Harness: "yoke-native", State: store.AgentStateActive}, "", dir, now), "seed agt-cli")
	fence, _ := orch.Leader().Fence()
	app, err := orch.HandleBlocked(context.Background(), fence, adapter.Event{
		Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "agt-cli",
		Payload: map[string]any{"kind": "approval", "request_id": "req-cli-1", "summary": "approve prod deploy"},
	})
	must(err, "handle blocked")

	runCLI := func(args ...string) string {
		cmd := exec.Command(yokeBin, args...)
		cmd.Env = append(os.Environ(), "YOKE_SOCKET="+cfg.SocketPath, "YOKE_HOME="+cfg.DataDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			log.Fatalf("yoke %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	lsOut := runCLI("approvals", "ls", "--json")
	if !strings.Contains(lsOut, app.Nonce) {
		log.Fatalf("yoke approvals ls missing nonce: %s", lsOut)
	}
	resOut := runCLI("approvals", "resolve", app.Nonce, "--decision", "allow")
	if !strings.Contains(resOut, "decision=allow") || !strings.Contains(resOut, "approver=unix:") || !strings.Contains(resOut, ":surface=cli") {
		log.Fatalf("unexpected resolve output (expected server-derived unix approver): %s", resOut)
	}
	rReplay := doJSON(http.MethodPost, ts.URL+"/v1/approvals/"+app.Nonce, map[string]string{"decision": "allow"}, "")
	_ = rReplay.Body.Close()
	rPerm := doJSON(http.MethodPost, ts.URL+"/v1/permissions/req-cli-1", map[string]string{"decision": "allow"}, "")
	_ = rPerm.Body.Close()
	if rReplay.StatusCode != 409 || rPerm.StatusCode != 404 {
		log.Fatalf("single approval route mismatch: replay=%d perm404=%d", rReplay.StatusCode, rPerm.StatusCode)
	}
	fmt.Printf("[PASS 4/7] Single approval route & real CLI over 0600 api.sock: `yoke approvals ls` + `yoke approvals resolve` succeeded (%s), replay->%d, /v1/permissions/->%d\n",
		resOut, rReplay.StatusCode, rPerm.StatusCode)
}

func demo5TCPBearerApprovalGuard(dir string) {
	cfg := config.Default()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.AuthToken = "demo-secret-bearer"
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	must(err, "open ds")
	defer ds.Close()
	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	must(err, "mgr")
	defer mgr.Close()

	now := time.Now().UTC()
	l, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:s5", "orchestrator", time.Hour, now)
	must(err, "lease")
	must(ds.UpsertManagedAgent(store.Agent{ID: "agt-tcp", Name: "tcp", Kind: "worker", State: store.AgentStateActive}, "", dir, now), "seed")
	app, err := ds.RecordAgentBlocked(store.LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken}, store.RecordBlockedReq{
		AgentID: "agt-tcp", AdapterRequestID: "req-tcp-1", Kind: "approval", Summary: "tcp check", MintApproval: true,
	}, now)
	must(err, "record blocked")

	apiSrv := api.NewServer(mgr, "")
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	must(err, "web server")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err, "listen tcp")
	hs := &http.Server{Handler: webSrv.Handler()}
	go func() { _ = hs.Serve(ln) }()
	defer hs.Close()

	base := "http://" + ln.Addr().String()
	rGetNoAuth := doJSON(http.MethodGet, base+"/v1/approvals", nil, "")
	_ = rGetNoAuth.Body.Close()
	rGetBearer := doJSON(http.MethodGet, base+"/v1/approvals", nil, cfg.AuthToken)
	_ = rGetBearer.Body.Close()
	rNoAuth := doJSON(http.MethodPost, base+"/v1/approvals/"+app.Nonce, map[string]string{"decision": "allow"}, "")
	_ = rNoAuth.Body.Close()
	rQuery := doJSON(http.MethodPost, base+"/v1/approvals/"+app.Nonce+"?token="+cfg.AuthToken, map[string]string{"decision": "allow"}, "")
	_ = rQuery.Body.Close()
	rBearer := doJSON(http.MethodPost, base+"/v1/approvals/"+app.Nonce, map[string]string{"decision": "allow", "approver_id": "spoofed-tcp-ops"}, cfg.AuthToken)
	var resolved store.Approval
	_ = json.NewDecoder(rBearer.Body).Decode(&resolved)
	_ = rBearer.Body.Close()
	if rGetNoAuth.StatusCode != 401 || rGetBearer.StatusCode != 200 || rNoAuth.StatusCode != 401 || rQuery.StatusCode != 401 || rBearer.StatusCode != 200 {
		log.Fatalf("TCP Bearer guard mismatch: getNoAuth=%d getBearer=%d noAuth=%d query=%d bearer=%d",
			rGetNoAuth.StatusCode, rGetBearer.StatusCode, rNoAuth.StatusCode, rQuery.StatusCode, rBearer.StatusCode)
	}
	if strings.Contains(resolved.ApproverID, "spoofed") || !strings.HasPrefix(resolved.ApproverID, "tcp:bearer:remote=") || resolved.ApproverTransport != "tcp" {
		log.Fatalf("expected server-derived TCP approver ignoring spoofed body, got %+v", resolved)
	}
	fmt.Printf("[PASS 5/7] TCP Bearer security guard on loopback /v1/approvals: GET no-auth->%d bearer->%d; POST no-header->%d ?token=->%d Bearer->%d (server-derived %s)\n",
		rGetNoAuth.StatusCode, rGetBearer.StatusCode, rNoAuth.StatusCode, rQuery.StatusCode, rBearer.StatusCode, resolved.ApproverID)
}

func demo6BlockedRoutingThroughOutbox(dir string) {
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	must(err, "open ds")
	defer ds.Close()
	var mu sync.Mutex
	curNow := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { mu.Lock(); defer mu.Unlock(); return curNow }
	var reasons []string
	var brokerErr error
	o, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, dir, newDemoAdapter("yoke-native", true)),
		Now: nowFn, BlockedTimeout: 20 * time.Second,
		Leader: orchestrator.LeaderConfig{InstanceID: "s6", LeaseTTL: time.Hour, Now: nowFn},
		OnBlockedNotice: func(_ context.Context, payload json.RawMessage) error {
			var m map[string]any
			_ = json.Unmarshal(payload, &m)
			mu.Lock()
			if r, ok := m["reason"].(string); ok {
				reasons = append(reasons, r)
			}
			mu.Unlock()
			return nil
		},
		CredentialBroker: func(context.Context, string, json.RawMessage) error { return brokerErr },
	})
	must(err, "orch")
	defer o.Stop()
	_, err = o.Leader().TryAcquire(nowFn())
	must(err, "acquire")
	fence, _ := o.Leader().Fence()

	must(ds.UpsertManagedAgent(store.Agent{ID: "warm-p", Name: "warm-p", Kind: "owner", State: store.AgentStateIdleWarm}, "", dir, nowFn()), "warm-p")
	must(ds.UpsertManagedAgent(store.Agent{ID: "sleep-p", Name: "sleep-p", Kind: "owner", State: store.AgentStateSleeping}, "", dir, nowFn()), "sleep-p")
	must(ds.UpsertManagedAgent(store.Agent{ID: "c-warm", Name: "c-warm", Kind: "worker", State: store.AgentStateActive}, "warm-p", dir, nowFn()), "c-warm")
	must(ds.UpsertManagedAgent(store.Agent{ID: "c-sleep", Name: "c-sleep", Kind: "worker", State: store.AgentStateActive}, "sleep-p", dir, nowFn()), "c-sleep")

	_, err = o.HandleBlocked(context.Background(), fence, adapter.Event{Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "c-warm", Payload: map[string]any{"kind": "approval", "request_id": "r1", "summary": "deploy"}})
	must(err, "approval")
	_, err = o.HandleBlocked(context.Background(), fence, adapter.Event{Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "c-warm", Payload: map[string]any{"kind": "input", "summary": "which env?"}})
	must(err, "input warm")
	_, err = o.HandleBlocked(context.Background(), fence, adapter.Event{Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "c-sleep", Payload: map[string]any{"kind": "input", "summary": "need schema"}})
	must(err, "input sleep")
	brokerErr = nil
	_, err = o.HandleBlocked(context.Background(), fence, adapter.Event{Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "c-warm", Payload: map[string]any{"kind": "auth", "summary": "refresh"}})
	must(err, "auth ok")
	brokerErr = errors.New("expired refresh token")
	_, err = o.HandleBlocked(context.Background(), fence, adapter.Event{Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "c-warm", Payload: map[string]any{"kind": "auth", "summary": "refresh"}})
	must(err, "auth fail")

	mu.Lock()
	curNow = curNow.Add(25 * time.Second)
	mu.Unlock()
	must(o.ReconcileOnce(context.Background()), "reconcile timeout")
	_, err = o.ProcessOutboxOnce(context.Background())
	must(err, "outbox")

	for _, want := range []string{"human_approval_required", "parent_sleeping_bypass", "credential_refresh_failed", "blocked_timeout"} {
		if !slices.Contains(reasons, want) {
			log.Fatalf("missing outbox reason %q in %v", want, reasons)
		}
	}
	fmt.Printf("[PASS 6/7] D2.6 blocked routing through transactional outbox: dispatched all 4 escalations (%s)\n", strings.Join(reasons, ", "))
}

func demo7S1ApprovalIntegrityAndSelfApproveBlocked(dir, yokeBin string) {
	must(os.MkdirAll(dir, 0o700), "mkdir s7")
	sockDir, err := os.MkdirTemp("", "yoke-demo-s7-")
	must(err, "mkdtemp s7 sock")
	defer os.RemoveAll(sockDir)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	must(err, "open ds s7")
	defer ds.Close()

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	must(err, "mgr s7")
	defer mgr.Close()

	now := time.Now().UTC()
	l, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:s7", "orchestrator", time.Hour, now)
	must(err, "lease s7")
	fence := store.LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken}
	must(ds.UpsertManagedAgent(store.Agent{ID: "agt-s1-demo", Name: "s1-worker", Kind: "worker", Harness: "yoke-native", State: store.AgentStateActive}, "", dir, now), "seed s7 agent")
	app, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-s1-demo", AdapterRequestID: "req-s7-1", Kind: "approval", Summary: "production database drop", MintApproval: true,
	}, now)
	must(err, "mint s7 approval")

	srv := api.NewServer(mgr, cfg.SocketPath)
	must(srv.StartUnixSocket(), "start s7 unix sock")
	defer srv.Close()

	// 1. Agent bash child: env stripped, GET /v1/approvals redacts nonce, POST /v1/approvals/{nonce} -> 403 approver_is_agent.
	_ = os.Setenv("YOKE_SOCKET", cfg.SocketPath)
	_ = os.Setenv("YOKE_TOKEN", "demo-secret-token")
	defer func() {
		_ = os.Unsetenv("YOKE_SOCKET")
		_ = os.Unsetenv("YOKE_TOKEN")
	}()

	resFile := filepath.Join(sockDir, "s7-probe.json")
	pyScript := fmt.Sprintf(`import json, os, socket
sock_path, nonce, out_path = %q, %q, %q
def req(method, path, body=""):
    h = [f"{method} {path} HTTP/1.1", "Host: yoke.sock", "Connection: close"]
    if body:
        h += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall(("\r\n".join(h) + "\r\n\r\n" + body).encode())
    buf = b""
    while True:
        d = s.recv(4096)
        if not d: break
        buf += d
    s.close()
    head, _, b = buf.decode("utf-8", "replace").partition("\r\n\r\n")
    return int(head.splitlines()[0].split()[1]), b
env_stripped = (not os.environ.get("YOKE_SOCKET")) and (not os.environ.get("YOKE_TOKEN")) and os.environ.get("YOKE_AGENT_PROCESS") == "1"
lst_st, lst_body = req("GET", "/v1/approvals")
redacted = (lst_st == 200) and (nonce not in lst_body)
post_st, post_body = req("POST", "/v1/approvals/" + nonce, '{"decision":"allow","approver_id":"human-1"}')
code = json.loads(post_body).get("code", "") if post_body else ""
with open(out_path, "w") as f:
    json.dump({"env_stripped": env_stripped, "list_redacted": redacted, "post_status": post_st, "post_code": code}, f)
`, cfg.SocketPath, app.Nonce, resFile)
	pyPath := filepath.Join(sockDir, "s7.py")
	must(os.WriteFile(pyPath, []byte(pyScript), 0o700), "write s7.py")

	reg := tools.NewRegistry("ses-s7-agent", dir, nil)
	argsJSON, _ := json.Marshal(map[string]string{"command": "python3 " + pyPath})
	bashRes := reg.Execute(context.Background(), "call-s7", "bash", argsJSON)
	if bashRes.IsError {
		log.Fatalf("s7 agent bash probe failed: %+v", bashRes)
	}
	var probeOut struct {
		EnvStripped  bool   `json:"env_stripped"`
		ListRedacted bool   `json:"list_redacted"`
		PostStatus   int    `json:"post_status"`
		PostCode     string `json:"post_code"`
	}
	rawProbe, err := os.ReadFile(resFile)
	must(err, "read s7 probe output")
	must(json.Unmarshal(rawProbe, &probeOut), "parse s7 probe output")
	if !probeOut.EnvStripped || !probeOut.ListRedacted || probeOut.PostStatus != 403 || probeOut.PostCode != "approver_is_agent" {
		log.Fatalf("S1 agent child defense failed: %+v", probeOut)
	}

	// 2. Human CLI resolves over 0600 api.sock -> 200 OK with server-derived unix:uid=<uid>:pid=<pid>:surface=cli.
	cmd := exec.Command(yokeBin, "approvals", "resolve", app.Nonce, "--decision", "allow", "--json")
	cmd.Env = append(os.Environ(), "YOKE_SOCKET="+cfg.SocketPath, "YOKE_HOME="+cfg.DataDir)
	cliOut, err := cmd.CombinedOutput()
	if err != nil {
		log.Fatalf("human CLI approvals resolve failed: %v\n%s", err, string(cliOut))
	}
	var resolved store.Approval
	must(json.Unmarshal(cliOut, &resolved), "parse human CLI resolved approval")
	if resolved.Decision != "allow" || resolved.ApproverTransport != "unix" || resolved.ApproverSurface != "cli" ||
		resolved.ApproverUID != os.Getuid() || resolved.ApproverPID <= 0 || !strings.HasPrefix(resolved.ApproverID, fmt.Sprintf("unix:uid=%d:pid=", os.Getuid())) {
		log.Fatalf("unexpected server-derived human CLI provenance: %+v", resolved)
	}

	// 3. Compiler emits honest approval_integrity:isolation gap at I1 and fails closed on min_isolation=I2 at I1.
	cat := spec.DefaultDescriptorCatalog()
	desc, _ := cat.Get("claude-code")
	spI1 := spec.IndexedSpec{
		Ref: "spec:s7-approval@000000000001", Name: "s7-approval", Hash: "000000000001",
		Spec: spec.AgentSpec{
			Metadata:  spec.Metadata{Name: "s7-approval"},
			Execution: spec.ExecutionContract{Harnesses: []string{"claude-code"}, MinIsolation: "I1"},
			Payload:   spec.OpaquePayload{PermissionMode: "default", Trimmed: true},
		},
	}
	compiledI1, err := spec.Compile(spI1, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I1", StrictSecurity: true, AllowAdvisory: true,
	})
	must(err, "compile I1 approval spec")
	hasGap := false
	for _, g := range compiledI1.Gaps {
		if g.Knob == "approval_integrity" && g.Slot == "approval_integrity" && g.Reason == "isolation" && g.SecurityRelevant {
			hasGap = true
		}
	}
	spI2 := spI1
	spI2.Spec = spI1.Spec.Clone()
	spI2.Spec.Execution.MinIsolation = "I2"
	_, i2Err := spec.Compile(spI2, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I1", StrictSecurity: true, AllowAdvisory: true,
	})
	if !hasGap || !errors.Is(i2Err, spec.ErrInsufficientIsolation) {
		log.Fatalf("S1 compiler honesty mismatch: hasGap=%v i2Err=%v", hasGap, i2Err)
	}

	fmt.Printf("[PASS 7/7] S1 approval integrity: agent bash env_stripped=%v list_redacted=%v self_approve->%d(%s); human CLI->200 (%s, uid=%d, pid=%d); I1 compiler emitted approval_integrity:isolation & I2@I1->ErrInsufficientIsolation\n",
		probeOut.EnvStripped, probeOut.ListRedacted, probeOut.PostStatus, probeOut.PostCode,
		resolved.ApproverID, resolved.ApproverUID, resolved.ApproverPID)
}
