package opencode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/testutil/fakeopencode"
)

var (
	fakeBinOnce sync.Once
	fakeBinPath string
	fakeBinErr  error
)

func getSharedFakeBinary(t *testing.T) string {
	t.Helper()
	fakeBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "tawl-fake-opencode-bin-*")
		if err != nil {
			fakeBinErr = err
			return
		}
		bin := filepath.Join(dir, "fake-opencode")
		cmd := exec.Command("go", "build", "-o", bin, "../../../scripts/fake-opencode")
		out, err := cmd.CombinedOutput()
		if err != nil {
			fakeBinErr = errors.New(err.Error() + ": " + string(out))
			return
		}
		fakeBinPath = bin
	})
	if fakeBinErr != nil {
		t.Fatalf("build fake-opencode: %v", fakeBinErr)
	}
	return fakeBinPath
}

type testEnv struct {
	t        *testing.T
	dir      string
	stateDir string
	ds       *store.DaemonStore
	adp      *Adapter
}

func newTestEnv(t *testing.T, tweak func(*Config)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "fake-state")
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	cfg := Config{
		Binary:         getSharedFakeBinary(t),
		Store:          ds,
		LeaseTTL:       5 * time.Second,
		StartupTimeout: 5 * time.Second,
		SleepTimeout:   3 * time.Second,
	}
	if tweak != nil {
		tweak(&cfg)
	}
	adp, err := New(cfg)
	if err != nil {
		t.Fatalf("New adapter: %v", err)
	}
	t.Cleanup(func() { _ = adp.Close() })

	return &testEnv{
		t:        t,
		dir:      dir,
		stateDir: stateDir,
		ds:       ds,
		adp:      adp,
	}
}

func (e *testEnv) policy() adapter.PolicyProfile {
	return adapter.PolicyProfile{
		Model:          "anthropic/fake-model-v2",
		ReportCapBytes: 2048,
		Env: map[string]string{
			"FAKE_OPENCODE_STATE_DIR": e.stateDir,
		},
	}
}

type collectingSink struct {
	mu     sync.Mutex
	events []adapter.Event
	usages []adapter.UsageRecord
	onEv   func(adapter.Event)
	onUse  func(adapter.UsageRecord)
}

func (s *collectingSink) EmitEvent(ev adapter.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	cb := s.onEv
	s.mu.Unlock()
	if cb != nil {
		cb(ev)
	}
}

func (s *collectingSink) EmitUsage(u adapter.UsageRecord) {
	s.mu.Lock()
	s.usages = append(s.usages, u)
	cb := s.onUse
	s.mu.Unlock()
	if cb != nil {
		cb(u)
	}
}

func (s *collectingSink) Events() []adapter.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

func assertFloatNear(t *testing.T, got, want float64, label string) {
	t.Helper()
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("%s: got %.6f, want %.6f", label, got, want)
	}
}

func procAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid)))
	return err == nil
}

func TestSharedServerModeTwoAgentsShareOnePIDAndSleepPreservesServer(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	// Start 2 agents concurrently on shared server mode (Standalone: false).
	respA, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agent-a",
		SessionID: "ses-a",
		WorkDir:   env.dir,
		WakeMode:  adapter.WakeModeFresh,
		Policy:    env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake agent-a: %v", err)
	}
	respB, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agent-b",
		SessionID: "ses-b",
		WorkDir:   env.dir,
		WakeMode:  adapter.WakeModeFresh,
		Policy:    env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake agent-b: %v", err)
	}

	if respA.PID <= 0 || respA.PID != respB.PID {
		t.Fatalf("expected both agents to share 1 server PID: a=%d b=%d", respA.PID, respB.PID)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 1 || pids[0] != respA.PID {
		t.Fatalf("expected exactly 1 shared server PID in OwnedPIDs, got %v", pids)
	}

	// Run turns concurrently on both agents to verify zero cross-session SSE event leakage!
	var wg sync.WaitGroup
	var outA, outB adapter.TaskOutcome
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		outA, errA = env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-a", TaskID: "t-a", Prompt: "REMEMBER:ALPHA-1"}, nil)
	}()
	go func() {
		defer wg.Done()
		outB, errB = env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-b", TaskID: "t-b", Prompt: "REMEMBER:BETA-2"}, nil)
	}()
	wg.Wait()

	if errA != nil || !strings.Contains(outA.Report, "ALPHA-1") {
		t.Fatalf("agent-a turn failed or leaked: out=%+v err=%v", outA, errA)
	}
	if errB != nil || !strings.Contains(outB.Report, "BETA-2") {
		t.Fatalf("agent-b turn failed or leaked: out=%+v err=%v", outB, errB)
	}

	// Sleep agent-a: lease released, shared server MUST stay alive for agent-b!
	if err := env.adp.Sleep(ctx, "agent-a"); err != nil {
		t.Fatalf("Sleep agent-a: %v", err)
	}
	if _, err := env.ds.GetSessionLease(respA.SessionKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected agent-a lease released, got %v", err)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 1 || pids[0] != respA.PID {
		t.Fatalf("shared server should remain alive after sleeping agent-a: pids=%v", pids)
	}

	// agent-b still completes warm turns cleanly.
	outB2, err := env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-b", TaskID: "t-b2", Prompt: "RECALL"}, nil)
	if err != nil || !strings.Contains(outB2.Report, "BETA-2") {
		t.Fatalf("agent-b warm recall failed: out=%+v err=%v", outB2, err)
	}
	assertFloatNear(t, outB2.UsageDelta.CostUSD, 0.000600, "agent-b warm delta")
}

func TestStandaloneModeSpawnsPrivateServerAndTearsDownToZeroProcessesOnSleep(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Standalone = true
	})
	ctx := context.Background()

	// Do NOT set FAKE_OPENCODE_STATE_DIR so fake-opencode uses the isolated XDG_DATA_HOME.
	policy := adapter.PolicyProfile{
		Model:          "anthropic/fake-model-v2",
		ReportCapBytes: 2048,
	}

	resp1, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "standalone-1",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   policy,
	})
	if err != nil {
		t.Fatalf("StartOrWake standalone-1: %v", err)
	}
	if resp1.PID <= 0 || !procAlive(resp1.PID) {
		t.Fatalf("expected live standalone server PID, got %d", resp1.PID)
	}

	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "standalone-1",
		TaskID:  "tsk-s1",
		Prompt:  "REMEMBER:JAIL-SAFE-99",
	}, nil)
	if err != nil || !strings.Contains(out1.Report, "JAIL-SAFE-99") {
		t.Fatalf("standalone turn 1: out=%+v err=%v", out1, err)
	}

	// Sleep tears down private server process group to 0 processes!
	if err := env.adp.Sleep(ctx, "standalone-1"); err != nil {
		t.Fatalf("Sleep standalone-1: %v", err)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("expected 0 OwnedPIDs after standalone Sleep, got %v", pids)
	}
	if procAlive(resp1.PID) {
		t.Fatalf("standalone server PID %d still alive after Sleep", resp1.PID)
	}

	// Wake back up with WakeModeResume -> fresh PID, same isolated XDG state, memory intact, delta cost intact!
	resp2, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "standalone-1",
		NativeSessionID: resp1.NativeSessionID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          policy,
	})
	if err != nil {
		t.Fatalf("resume standalone-1: %v", err)
	}
	if !resp2.Resumed || resp2.PID == resp1.PID || resp2.PID <= 0 {
		t.Fatalf("expected resumed standalone with new PID: resp1=%+v resp2=%+v", resp1, resp2)
	}

	out2, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "standalone-1",
		TaskID:  "tsk-s2",
		Prompt:  "RECALL",
	}, nil)
	if err != nil || !strings.Contains(out2.Report, "JAIL-SAFE-99") {
		t.Fatalf("standalone resumed recall: out=%+v err=%v", out2, err)
	}
	assertFloatNear(t, out2.UsageDelta.CostUSD, 0.000600, "standalone resumed delta (no double counting)")
}

func startFakeHTTPServer(t *testing.T, opts fakeopencode.Options) string {
	t.Helper()
	srv, err := fakeopencode.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})
	return ts.URL
}

func TestRunTaskEventsCapReportUnknownEventsAndCostReset(t *testing.T) {
	tsURL := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) {
		cfg.ServerURL = tsURL
	})
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-events",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// 1. Tool call + normalized C6 events + C8 usage
	sink1 := &collectingSink{}
	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-events",
		TaskID:  "tsk-tool",
		Prompt:  "TOOL_CALL inspect readme",
	}, sink1)
	if err != nil || out1.Status != adapter.TaskCompleted {
		t.Fatalf("TOOL_CALL: out=%+v err=%v", out1, err)
	}
	assertFloatNear(t, out1.UsageDelta.CostUSD, 0.001200, "turn 1 delta")
	var sawStarted, sawToolCall, sawToolRes, sawLLM, sawCompleted bool
	for _, ev := range sink1.Events() {
		switch ev.Type {
		case "turn.started":
			sawStarted = true
		case "tool.called":
			sawToolCall = true
		case "tool.result":
			sawToolRes = true
		case "llm.response":
			sawLLM = true
		case "task.completed":
			sawCompleted = true
		}
	}
	if !sawStarted || !sawToolCall || !sawToolRes || !sawLLM || !sawCompleted {
		t.Fatalf("missing normalized events: started=%v call=%v res=%v llm=%v done=%v",
			sawStarted, sawToolCall, sawToolRes, sawLLM, sawCompleted)
	}

	// 2. Report cap enforcement
	outBig, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-events",
		TaskID:  "tsk-big",
		Prompt:  "BIG_REPORT",
	}, nil)
	if err != nil || !outBig.ReportTruncated || len(outBig.Report) > 2048 {
		t.Fatalf("BIG_REPORT cap failed: truncated=%v len=%d err=%v", outBig.ReportTruncated, len(outBig.Report), err)
	}
	if !strings.Contains(outBig.Report, "HEAD_MARKER:") || !strings.Contains(outBig.Report, ":TAIL_MARKER") {
		t.Fatalf("BIG_REPORT did not preserve head+tail markers: %q", outBig.Report)
	}

	// 3. Unknown native event preserved in RawPayload
	sinkUnk := &collectingSink{}
	outUnk, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-events",
		TaskID:  "tsk-unk",
		Prompt:  "UNKNOWN_EVENT",
	}, sinkUnk)
	if err != nil || outUnk.Status != adapter.TaskCompleted {
		t.Fatalf("UNKNOWN_EVENT: out=%+v err=%v", outUnk, err)
	}
	sawUnknown := false
	for _, ev := range sinkUnk.Events() {
		if ev.Layer == adapter.LayerHarness && ev.Type == "native.vendor.custom_metric" && len(ev.RawPayload) > 0 {
			sawUnknown = true
		}
	}
	if !sawUnknown {
		t.Fatalf("unknown native event not preserved with RawPayload: %+v", sinkUnk.Events())
	}

	// 4. Cost watermark reset emits C6 harness event "cost.watermark_reset"
	sinkReset := &collectingSink{}
	outReset, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-events",
		TaskID:  "tsk-reset",
		Prompt:  "COST_RESET",
	}, sinkReset)
	if err != nil || outReset.Status != adapter.TaskCompleted {
		t.Fatalf("COST_RESET: out=%+v err=%v", outReset, err)
	}
	assertFloatNear(t, outReset.UsageDelta.CostUSD, 0.000500, "cost reset delta")
	var resetEv *adapter.Event
	for _, ev := range sinkReset.Events() {
		if ev.Layer == adapter.LayerHarness && ev.Type == "cost.watermark_reset" {
			c := ev
			resetEv = &c
		}
	}
	if resetEv == nil {
		t.Fatalf("expected cost.watermark_reset event")
	}
	if resetEv.Payload["prev_total_usd"] == nil || resetEv.Payload["cur_total_usd"] == nil || resetEv.Payload["delta_usd"] == nil {
		t.Fatalf("cost.watermark_reset payload incomplete: %+v", resetEv.Payload)
	}
}

func TestDeliverActiveTurnGuardAndMidTurnSteer(t *testing.T) {
	tsURL := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-steer",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var once sync.Once
	var fuErr, pkErr, stErr error
	sink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				once.Do(func() {
					fuErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "hold",
					})
					pkErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer", Mode: adapter.ModePark, Urgency: adapter.UrgencyPassive, Body: "park",
					})
					stErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer", Mode: adapter.ModeSteer, Urgency: adapter.UrgencyImmediate, Body: "CHANGE_COURSE",
					})
				})
			}
		},
	}

	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-steer",
		TaskID:  "tsk-steer",
		Prompt:  "STEER_WAIT run",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("steer turn: out=%+v err=%v", out, err)
	}
	if !errors.Is(fuErr, adapter.ErrTurnActive) || !errors.Is(pkErr, adapter.ErrTurnActive) || stErr != nil {
		t.Fatalf("D2.8 guard mismatch: follow_up=%v park=%v steer=%v", fuErr, pkErr, stErr)
	}
	if !strings.Contains(out.Report, "STEERED:CHANGE_COURSE") {
		t.Fatalf("expected steered report, got %q", out.Report)
	}
}

func TestFencedInterruptAndCancelTask(t *testing.T) {
	tsURL := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-int",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// Turn 1: stale expectedTurn (99) is a no-op; matching expectedTurn (1) aborts cleanly!
	var staleErr, matchErr error
	intDone := make(chan struct{})
	var once sync.Once
	sink1 := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				once.Do(func() {
					go func() {
						defer close(intDone)
						staleErr = env.adp.Interrupt(ctx, "agent-int", 99)
						matchErr = env.adp.Interrupt(ctx, "agent-int", 1)
					}()
				})
			}
		},
	}
	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-int-1",
		Prompt:  "INTERRUPT_WAIT",
	}, sink1)
	<-intDone
	if err != nil || staleErr != nil || matchErr != nil {
		t.Fatalf("interrupt errors: run=%v stale=%v match=%v", err, staleErr, matchErr)
	}
	if out1.Status != adapter.TaskFailed || !strings.Contains(out1.Report, "ABORTED_CLEANLY") {
		t.Fatalf("expected aborted turn 1, got %+v", out1)
	}

	// Turn 2: CancelTask marks canceled and aborts cleanly while keeping worker alive!
	var cancelOnce sync.Once
	sink2 := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				cancelOnce.Do(func() {
					go func() {
						_ = env.adp.CancelTask(ctx, "agent-int", "tsk-cancel-2")
					}()
				})
			}
		},
	}
	out2, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-cancel-2",
		Prompt:  "INTERRUPT_WAIT",
	}, sink2)
	if err != nil || out2.Status != adapter.TaskCanceled {
		t.Fatalf("expected TaskCanceled, got out=%+v err=%v", out2, err)
	}

	// Turn 3: worker is still awake and healthy!
	out3, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-after",
		Prompt:  "still alive",
	}, nil)
	if err != nil || out3.Status != adapter.TaskCompleted {
		t.Fatalf("post-cancel turn failed: out=%+v err=%v", out3, err)
	}
}

func TestRespondPermissionValidationBeforeDeleteAndTransportRestore(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})

	// Wrap handler to inject a single transient 500 error on the first valid permission POST.
	var failFirstPost sync.Mutex
	shouldFailOnce := true
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/permissions/") && r.Method == http.MethodPost {
			failFirstPost.Lock()
			fail := shouldFailOnce
			shouldFailOnce = false
			failFirstPost.Unlock()
			if fail {
				http.Error(w, "transient failure", http.StatusInternalServerError)
				return
			}
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-perm",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var invalidErr, transientErr, retryErr error
	var sawBlocked, sawResumed bool
	sink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
				sawBlocked = true
				reqID, _ := ev.Payload["request_id"].(string)
				// 1. Invalid decision MUST fail BEFORE removing pending permission.
				invalidErr = env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID: "agent-perm", RequestID: reqID, Behavior: "invalid_mode",
				})
				// 2. Transport/HTTP 500 error MUST restore pending permission since worker is open.
				transientErr = env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID: "agent-perm", RequestID: reqID, Behavior: adapter.PermissionAllow,
				})
				// 3. Retry MUST succeed and emit agent.resumed!
				retryErr = env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID: "agent-perm", RequestID: reqID, Behavior: adapter.PermissionAllow,
				})
			}
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.resumed" {
				sawResumed = true
			}
		},
	}

	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-perm",
		TaskID:  "tsk-perm",
		Prompt:  "ASK_PERM bash",
	}, sink)
	if invalidErr == nil || transientErr == nil || retryErr != nil {
		t.Fatalf("permission retry sequence failed: invalid=%v transient=%v retry=%v", invalidErr, transientErr, retryErr)
	}
	if err != nil || !sawBlocked || !sawResumed || !strings.Contains(out.Report, "PERM_APPROVED") {
		t.Fatalf("permission turn failed: blocked=%v resumed=%v out=%+v err=%v", sawBlocked, sawResumed, out, err)
	}
}

func TestHandleResultKeepsTurnActiveUntilEventsEmitted(t *testing.T) {
	tsURL := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-order",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var deliverDuringUsageErr, deliverDuringCompletedErr error
	var sawUsage, sawCompleted bool
	sink := adapter.CallbackSink{
		OnUsage: func(u adapter.UsageRecord) {
			sawUsage = true
			deliverDuringUsageErr = env.adp.Deliver(ctx, adapter.DeliverReq{
				AgentID: "agent-order", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "early",
			})
		},
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "task.completed" {
				sawCompleted = true
				deliverDuringCompletedErr = env.adp.Deliver(ctx, adapter.DeliverReq{
					AgentID: "agent-order", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "early2",
				})
			}
		},
	}

	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-order",
		TaskID:  "tsk-order",
		Prompt:  "check ordering",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask: out=%+v err=%v", out, err)
	}
	if !sawUsage || !sawCompleted {
		t.Fatalf("missing callbacks: usage=%v completed=%v", sawUsage, sawCompleted)
	}
	if !errors.Is(deliverDuringUsageErr, adapter.ErrTurnActive) || !errors.Is(deliverDuringCompletedErr, adapter.ErrTurnActive) {
		t.Fatalf("turnActive cleared too early: usageErr=%v completedErr=%v", deliverDuringUsageErr, deliverDuringCompletedErr)
	}
}

func TestLeaseLossAbortsTurnAndTearsDownStandaloneServer(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Standalone = true
		cfg.LeaseTTL = 120 * time.Millisecond
	})
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-loss",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{ReportCapBytes: 2048},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	srvPID := resp.PID

	turnStarted := make(chan struct{})
	var startOnce sync.Once
	turnDoneCh := make(chan error, 1)
	go func() {
		_, rerr := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agent-loss",
			TaskID:  "tsk-loss",
			Prompt:  "INTERRUPT_WAIT",
		}, adapter.CallbackSink{
			OnEvent: func(ev adapter.Event) {
				if ev.Type == "tool.called" {
					startOnce.Do(func() { close(turnStarted) })
				}
			},
		})
		turnDoneCh <- rerr
	}()

	select {
	case <-turnStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("turn did not reach tool.called")
	}

	// Simulate lease loss: release lease and let another holder take it.
	lease, err := env.ds.GetSessionLease(resp.SessionKey)
	if err != nil {
		t.Fatalf("GetSessionLease: %v", err)
	}
	if err := env.ds.ReleaseSessionLease(resp.SessionKey, lease.HolderID, lease.FenceToken); err != nil {
		t.Fatalf("ReleaseSessionLease: %v", err)
	}
	if _, err := env.ds.AcquireSessionLease(resp.SessionKey, "other-owner", "headless", time.Minute, time.Now().UTC()); err != nil {
		t.Fatalf("AcquireSessionLease replacement: %v", err)
	}

	select {
	case <-turnDoneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("RunTask did not abort promptly on lease loss")
	}

	// Wait for standalone server teardown.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(env.adp.OwnedPIDs()) == 0 && !procAlive(srvPID) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(env.adp.OwnedPIDs()) != 0 || procAlive(srvPID) {
		t.Fatalf("standalone server PID %d survived lease loss (owned=%v)", srvPID, env.adp.OwnedPIDs())
	}
}

func TestAttachPTYHandoffLeaseLossProcessGroupAndUnrelatedSessionSafety(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.LeaseTTL = 120 * time.Millisecond
	})
	ctx := context.Background()

	// 1. Start headless worker on sidLive under agent-pty.
	respLive, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-pty",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake sidLive: %v", err)
	}

	// 2. AttachPTY under SAME agentID but targeting DIFFERENT session sidOther MUST NOT stop sidLive!
	sidOther := "ses_other_" + uuid.NewString()
	var otherOut bytes.Buffer
	if err := env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-pty",
		NativeSessionID: sidOther,
		WorkDir:         env.dir,
		Policy:          env.policy(),
		Stdin:           strings.NewReader("hello other\n/exit\n"),
		Stdout:          &otherOut,
		Stderr:          &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("AttachPTY sidOther: %v", err)
	}
	if !strings.Contains(otherOut.String(), "FAKE_OPENCODE_PTY") || !strings.Contains(otherOut.String(), "healthy=true") {
		t.Fatalf("unexpected PTY output: %q", otherOut.String())
	}
	// sidLive MUST still be awake!
	outStill, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-pty",
		TaskID:  "tsk-still",
		Prompt:  "REMEMBER:STILL-AWAKE",
	}, nil)
	if err != nil || !strings.Contains(outStill.Report, "STILL-AWAKE") {
		t.Fatalf("unrelated sidLive worker was disrupted by AttachPTY on sidOther: out=%+v err=%v", outStill, err)
	}

	// 3. AttachPTY on sidLive stops the headless worker cleanly first and runs interactive opencode --server <url> --session <id>.
	var ptyArgs []string
	var ptyOut bytes.Buffer
	origRunner := env.adp.defaultPTYRunner
	env.adp.cfg.PTYRunner = func(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
		ptyArgs = slices.Clone(cmd.Args)
		if cmd.Cancel == nil || cmd.WaitDelay <= 0 {
			return errors.New("expected cmd.Cancel and cmd.WaitDelay configured")
		}
		return origRunner(pctx, cmd, req)
	}
	if err := env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-pty",
		NativeSessionID: respLive.NativeSessionID,
		WorkDir:         env.dir,
		Policy:          env.policy(),
		Stdin:           strings.NewReader("interactive line\n/exit\n"),
		Stdout:          &ptyOut,
		Stderr:          &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("AttachPTY sidLive: %v", err)
	}
	if !slices.Contains(ptyArgs, "--server") || !slices.Contains(ptyArgs, "--session") || !slices.Contains(ptyArgs, respLive.NativeSessionID) {
		t.Fatalf("unexpected PTY args: %v", ptyArgs)
	}
	if _, err := env.ds.GetSessionLease(respLive.SessionKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected PTY lease released after exit, got %v", err)
	}

	// 4. Verify PTY lease loss cancels ptyCtx AND kills process group grandchild!
	grandchildFile := filepath.Join(env.dir, "pty-gc.pid")
	ptyScript := filepath.Join(env.dir, "pty-group.sh")
	scriptBody := "#!/bin/sh\nsleep 30 &\necho $! > " + grandchildFile + "\nwait\n"
	if err := os.WriteFile(ptyScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatalf("write pty script: %v", err)
	}
	// Point adapter at external server URL so Binary is only invoked for PTY.
	tsURL := startFakeHTTPServer(t, fakeopencode.Options{StateDir: env.stateDir})

	ptyAdp, err := New(Config{
		Binary:    ptyScript,
		ServerURL: tsURL,
		Store:     env.ds,
		LeaseTTL:  120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New ptyAdp: %v", err)
	}
	defer func() { _ = ptyAdp.Close() }()

	sidLoss := "ses_pty_loss_" + uuid.NewString()
	ptyDone := make(chan error, 1)
	go func() {
		ptyDone <- ptyAdp.AttachPTY(ctx, adapter.AttachPTYReq{
			AgentID:         "agent-pty-loss",
			NativeSessionID: sidLoss,
			WorkDir:         env.dir,
			Policy:          env.policy(),
			Stdout:          &bytes.Buffer{},
			Stderr:          &bytes.Buffer{},
		})
	}()

	var ptyLease store.SessionLease
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		l, lerr := env.ds.GetSessionLease(sidLoss)
		if lerr == nil && l.Mode == "pty" {
			if b, rerr := os.ReadFile(grandchildFile); rerr == nil && strings.TrimSpace(string(b)) != "" {
				ptyLease = l
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if ptyLease.Mode != "pty" {
		t.Fatalf("PTY never acquired lease or spawned grandchild")
	}

	_ = env.ds.ReleaseSessionLease(sidLoss, ptyLease.HolderID, ptyLease.FenceToken)
	if _, err := env.ds.AcquireSessionLease(sidLoss, "replacement", "headless", time.Minute, time.Now().UTC()); err != nil {
		t.Fatalf("replacement lease: %v", err)
	}

	select {
	case <-ptyDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("AttachPTY did not cancel on ErrLeaseLost")
	}

	gcBytes, _ := os.ReadFile(grandchildFile)
	gcPID, _ := strconv.Atoi(strings.TrimSpace(string(gcBytes)))
	if gcPID > 0 {
		dead := false
		for i := 0; i < 30; i++ {
			if !procAlive(gcPID) {
				dead = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !dead {
			t.Fatalf("grandchild PID %d survived PTY process-group cancel", gcPID)
		}
	}
}

func TestForkDoesNotMutateSourceAndSyncMessageServerWorks(t *testing.T) {
	// Also test SyncMessage: true (blocking POST /session/{id}/message) to verify both async and blocking servers!
	tsURL := startFakeHTTPServer(t, fakeopencode.Options{
		StateDir:    t.TempDir(),
		SyncMessage: true,
	})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	start, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-fork",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-fork",
		TaskID:  "tsk-f1",
		Prompt:  "REMEMBER:ROOT-STATE",
	}, nil)
	if err != nil || !strings.Contains(out1.Report, "ROOT-STATE") {
		t.Fatalf("turn 1: out=%+v err=%v", out1, err)
	}

	forkID := "ses_fork_" + uuid.NewString()
	fResp, err := env.adp.Fork(ctx, adapter.ForkReq{
		SourceNativeID: start.NativeSessionID,
		TargetNativeID: forkID,
		WorkDir:        env.dir,
		Policy:         env.policy(),
		Prompt:         "REMEMBER:FORK-BRANCH",
	})
	if err != nil || fResp.NativeSessionID != forkID {
		t.Fatalf("Fork: resp=%+v err=%v", fResp, err)
	}

	// Source session must remain unmutated!
	outSrc, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-fork",
		TaskID:  "tsk-f2",
		Prompt:  "RECALL",
	}, nil)
	if err != nil || !strings.Contains(outSrc.Report, "ROOT-STATE") {
		t.Fatalf("source session mutated by Fork: out=%+v err=%v", outSrc, err)
	}

	// Forked session has FORK-BRANCH!
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-fork-child",
		NativeSessionID: forkID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake fork child: %v", err)
	}
	outFork, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-fork-child",
		TaskID:  "tsk-f3",
		Prompt:  "RECALL",
	}, nil)
	if err != nil || !strings.Contains(outFork.Report, "FORK-BRANCH") {
		t.Fatalf("fork child recall failed: out=%+v err=%v", outFork, err)
	}
}

func TestTerminateForceAbortsAndKillsStandalone(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Standalone = true
	})
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-term",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{ReportCapBytes: 2048},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	started := make(chan struct{})
	var once sync.Once
	runDone := make(chan error, 1)
	go func() {
		_, rerr := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agent-term",
			TaskID:  "tsk-term",
			Prompt:  "INTERRUPT_WAIT",
		}, adapter.CallbackSink{
			OnEvent: func(ev adapter.Event) {
				if ev.Type == "tool.called" {
					once.Do(func() { close(started) })
				}
			},
		})
		runDone <- rerr
	}()

	<-started
	if err := env.adp.Terminate(ctx, "agent-term"); err != nil {
		t.Fatalf("Terminate: %v", err)
	}

	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("RunTask did not unblock after Terminate")
	}

	if len(env.adp.OwnedPIDs()) != 0 || procAlive(resp.PID) {
		t.Fatalf("standalone PID %d survived Terminate (owned=%v)", resp.PID, env.adp.OwnedPIDs())
	}
	if _, err := env.ds.GetSessionLease(resp.SessionKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("lease not released on Terminate: %v", err)
	}
}

func TestStartOrWakeWaitsForDyingWorkerAndRespectsCtxDone(t *testing.T) {
	tsURL := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-dying",
		WorkDir: env.dir,
		Policy:  env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// Mark worker closed while its SSE loop is still exiting (exitedCh still open).
	w := env.adp.getWorker("agent-dying")
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()

	// StartOrWake with short ctx MUST return context.DeadlineExceeded instead of returning the dying worker!
	shortCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	_, err = env.adp.StartOrWake(shortCtx, adapter.StartOrWakeReq{
		AgentID:         "agent-dying",
		NativeSessionID: resp.NativeSessionID,
		WorkDir:         env.dir,
		Policy:          env.policy(),
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded waiting on dying worker, got %v", err)
	}

	// Now let the dying worker finish teardown cleanly.
	w.streamCancel()
	w.closeActiveStream()
	<-w.exitedCh

	// Replacement StartOrWake succeeds cleanly.
	resp2, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-dying",
		NativeSessionID: resp.NativeSessionID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	})
	if err != nil || !resp2.Resumed {
		t.Fatalf("replacement StartOrWake failed: resp=%+v err=%v", resp2, err)
	}
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-dying",
		TaskID:  "tsk-after-dying",
		Prompt:  "alive check",
	}, nil)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask on replacement failed: out=%+v err=%v", out, err)
	}

	// Sanity check unused json import avoided
	_ = json.Valid([]byte(`{}`))
}

func TestIdleSSEReconnectGatesRunTaskAndNeverMissesEvents(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})

	// First /event connection closes right after sending server.connected, simulating
	// an idle SSE disconnect; second /event connection stays open normally.
	var mu sync.Mutex
	eventCalls := 0
	secondConnected := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/event" {
			mu.Lock()
			eventCalls++
			callNum := eventCalls
			mu.Unlock()
			if callNum == 1 {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: {\"type\":\"server.connected\",\"properties\":{}}\n\n"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				// Drop idle SSE connection abruptly after a brief moment.
				time.Sleep(30 * time.Millisecond)
				return
			}
			if callNum == 2 {
				// Delay reconnect slightly so RunTask must block on streamConnected!
				time.Sleep(80 * time.Millisecond)
				close(secondConnected)
			}
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-reconn",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// Wait until first SSE drop triggers reconnect, then immediately call RunTask.
	time.Sleep(50 * time.Millisecond)
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-reconn",
		TaskID:  "tsk-reconn",
		Prompt:  "REMEMBER:AFTER-RECONNECT",
	}, nil)
	if err != nil || out.Status != adapter.TaskCompleted || !strings.Contains(out.Report, "AFTER-RECONNECT") {
		t.Fatalf("RunTask across idle SSE reconnect failed: out=%+v err=%v", out, err)
	}

	select {
	case <-secondConnected:
	default:
		t.Fatalf("expected second SSE connection to have been established")
	}
}

func TestMidTurnSSEDisconnectFailsTurnWithoutHangAndReleasesLease(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})
	dropStream := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/event" {
			// Proxy SSE stream but allow test to force-close mid-turn!
			ctx, cancel := context.WithCancel(r.Context())
			go func() {
				select {
				case <-dropStream:
					cancel()
				case <-ctx.Done():
				}
			}()
			srv.Handler().ServeHTTP(w, r.WithContext(ctx))
			return
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-drop",
		WorkDir: env.dir,
		Policy:  env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var dropOnce sync.Once
	out, runErr := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-drop",
		TaskID:  "tsk-drop",
		Prompt:  "INTERRUPT_WAIT",
	}, adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				dropOnce.Do(func() { close(dropStream) })
			}
		},
	})
	if runErr == nil || out.Status != adapter.TaskFailed {
		t.Fatalf("expected TaskFailed on mid-turn SSE drop: out=%+v err=%v", out, runErr)
	}

	// Lease MUST be released after worker exits on mid-turn stream disconnect.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, lerr := env.ds.GetSessionLease(resp.SessionKey); errors.Is(lerr, store.ErrNotFound) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("lease %q was not released after mid-turn SSE disconnect", resp.SessionKey)
}

func TestServerGeneratedSessionIDReKeysSingleWriterLease(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})
	const serverAssignedID = "ses_server_authoritative_99"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/session" && r.Method == http.MethodPost {
			// Rewrite CreateSession request to force serverAssignedID (like real opencode).
			req2 := r.Clone(r.Context())
			req2.Body = http.NoBody
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body == nil {
				body = map[string]any{}
			}
			body["id"] = serverAssignedID
			b, _ := json.Marshal(body)
			req2.Body = io.NopCloser(bytes.NewReader(b))
			req2.ContentLength = int64(len(b))
			srv.Handler().ServeHTTP(w, req2)
			return
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-srv-id",
		WorkDir: env.dir,
		Policy:  env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	if resp.NativeSessionID != serverAssignedID || resp.SessionKey != serverAssignedID {
		t.Fatalf("expected lease re-keyed to %q, got resp=%+v", serverAssignedID, resp)
	}

	// Second adapter trying to AttachPTY on serverAssignedID MUST get store.ErrLeaseHeld!
	adp2, err := New(Config{
		Binary:    getSharedFakeBinary(t),
		ServerURL: ts.URL,
		Store:     env.ds,
		LeaseTTL:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New adp2: %v", err)
	}
	defer func() { _ = adp2.Close() }()

	err = adp2.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "other-caller",
		NativeSessionID: serverAssignedID,
		WorkDir:         env.dir,
		Policy:          env.policy(),
	})
	if !errors.Is(err, store.ErrLeaseHeld) {
		t.Fatalf("expected ErrLeaseHeld on authoritative session ID, got %v", err)
	}
}

func TestStandaloneAttachPTYTearsDownPrivateServerOnExit(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Standalone = true
	})
	ctx := context.Background()

	policy := adapter.PolicyProfile{ReportCapBytes: 2048}
	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-std-pty",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   policy,
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var ptyOut bytes.Buffer
	if err := env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-std-pty",
		NativeSessionID: resp.NativeSessionID,
		WorkDir:         env.dir,
		Policy:          policy,
		Stdin:           strings.NewReader("standalone pty check\n/exit\n"),
		Stdout:          &ptyOut,
		Stderr:          &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("AttachPTY standalone: %v", err)
	}
	if !strings.Contains(ptyOut.String(), "healthy=true") {
		t.Fatalf("standalone PTY did not reach healthy private server: %q", ptyOut.String())
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("expected 0 OwnedPIDs after standalone AttachPTY exit, got %v", pids)
	}
}

func TestMultiMessageTurnSumsTokensAndCostsPerMessageID(t *testing.T) {
	env := newTestEnv(t, nil)
	w := &worker{
		adapter:         env.adp,
		agentID:         "agent-multi-msg",
		sessionID:       "ses-multi",
		sessionKey:      "ses-multi",
		nativeSessionID: "ses-multi",
		policy:          adapter.PolicyProfile{ReportCapBytes: 2048},
		pendingPerms:    make(map[string]*pendingPerm),
	}
	sink := &collectingSink{}
	doneCh := make(chan turnDone, 1)
	w.currentTask = &activeTurn{
		taskID:          "task-multi",
		sessionID:       "ses-multi",
		turnSeq:         1,
		sink:            sink,
		doneCh:          doneCh,
		finishedCh:      make(chan struct{}),
		startedAt:       env.adp.now(),
		emittedToolCall: make(map[string]bool),
		emittedToolRes:  make(map[string]bool),
		usage: usageAcc{
			msgCosts: make(map[string]float64),
		},
	}
	w.turnActive = true

	// Step 1 (msg_1): partial update then final update (same ID -> idempotent overwrite).
	w.handleWireEvent(WireEvent{
		Type: "message.updated",
		Properties: json.RawMessage(`{
			"info": {
				"id": "msg_1", "sessionID": "ses-multi", "role": "assistant",
				"providerID": "anthropic", "modelID": "claude-sonnet", "cost": 0.01,
				"tokens": {"input": 50, "output": 10, "cache": {"read": 100, "write_5m": 20, "write_1h": 5}}
			}
		}`),
	})
	w.handleWireEvent(WireEvent{
		Type: "message.updated",
		Properties: json.RawMessage(`{
			"info": {
				"id": "msg_1", "sessionID": "ses-multi", "role": "assistant",
				"providerID": "anthropic", "modelID": "claude-sonnet", "cost": 0.02,
				"tokens": {"input": 100, "output": 30, "cache": {"read": 500, "write_5m": 40, "write_1h": 10}}
			}
		}`),
	})
	// Step 2 (msg_2): second assistant message after tool execution (distinct ID -> summed).
	w.handleWireEvent(WireEvent{
		Type: "message.updated",
		Properties: json.RawMessage(`{
			"info": {
				"id": "msg_2", "sessionID": "ses-multi", "role": "assistant",
				"providerID": "anthropic", "modelID": "claude-sonnet", "cost": 0.03,
				"tokens": {"input": 120, "output": 45, "cache": {"read": 900, "write": 15}}
			}
		}`),
	})
	w.handleWireEvent(WireEvent{
		Type:       "session.idle",
		Properties: json.RawMessage(`{"sessionID": "ses-multi", "report": "done"}`),
	})

	res := <-doneCh
	if res.err != nil {
		t.Fatalf("unexpected turn err: %v", res.err)
	}
	u := res.outcome.UsageDelta
	if u.InputTokens != 220 {
		t.Errorf("InputTokens = %d, want 220 (100+120)", u.InputTokens)
	}
	if u.OutputTokens != 75 {
		t.Errorf("OutputTokens = %d, want 75 (30+45)", u.OutputTokens)
	}
	if u.CacheReadTokens != 1400 {
		t.Errorf("CacheReadTokens = %d, want 1400 (500+900)", u.CacheReadTokens)
	}
	if u.CacheWrite5mTokens != 55 {
		t.Errorf("CacheWrite5mTokens = %d, want 55 (40+15)", u.CacheWrite5mTokens)
	}
	if u.CacheWrite1hTokens != 10 {
		t.Errorf("CacheWrite1hTokens = %d, want 10", u.CacheWrite1hTokens)
	}
	if math.Abs(u.CostUSD-0.05) > 1e-9 {
		t.Errorf("CostUSD = %v, want 0.05", u.CostUSD)
	}
}

func TestCancelTaskConcurrentWithStreamDisconnectNoRace(t *testing.T) {
	for iter := 0; iter < 10; iter++ {
		sseConnected := make(chan struct{}, 1)
		dropSSE := make(chan struct{})
		postEntered := make(chan struct{}, 1)

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/global/health" || r.URL.Path == "/health":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"healthy":true}`))
			case r.URL.Path == "/session" && r.Method == http.MethodPost:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"ses_cancel_race"}`))
			case r.URL.Path == "/event" && r.Method == http.MethodGet:
				w.Header().Set("Content-Type", "text/event-stream")
				flusher, _ := w.(http.Flusher)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: {\"type\":\"server.connected\",\"properties\":{}}\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
				select {
				case sseConnected <- struct{}{}:
				default:
				}
				<-dropSSE
			case strings.HasSuffix(r.URL.Path, "/message") && r.Method == http.MethodPost:
				select {
				case postEntered <- struct{}{}:
				default:
				}
				w.WriteHeader(http.StatusAccepted)
			case strings.HasSuffix(r.URL.Path, "/abort") && r.Method == http.MethodPost:
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))

		env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
		ctx := context.Background()
		if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:  "agent-cancel-race",
			WorkDir:  env.dir,
			WakeMode: adapter.WakeModeFresh,
			Policy:   env.policy(),
		}); err != nil {
			ts.Close()
			t.Fatalf("StartOrWake: %v", err)
		}
		<-sseConnected

		runDone := make(chan error, 1)
		go func() {
			_, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
				AgentID: "agent-cancel-race",
				TaskID:  "task-cancel-race",
				Prompt:  "block until disconnect",
			}, &collectingSink{})
			runDone <- err
		}()
		<-postEntered

		// Race CancelTask against mid-turn SSE stream disconnect.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = env.adp.CancelTask(ctx, "agent-cancel-race", "task-cancel-race")
		}()
		go func() {
			defer wg.Done()
			close(dropSSE)
		}()
		wg.Wait()
		<-runDone

		_ = env.adp.Close()
		ts.CloseClientConnections()
		ts.Close()
	}
}
