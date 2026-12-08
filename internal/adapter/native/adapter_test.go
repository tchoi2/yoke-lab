package native_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/adapter/native"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
)

type collectingSink struct {
	mu     sync.Mutex
	events []adapter.Event
	usages []adapter.UsageRecord
	onEv   func(adapter.Event)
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
	s.mu.Unlock()
}

func (s *collectingSink) Events() []adapter.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]adapter.Event, len(s.events))
	copy(out, s.events)
	return out
}

func (s *collectingSink) Usages() []adapter.UsageRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]adapter.UsageRecord, len(s.usages))
	copy(out, s.usages)
	return out
}

type scriptProvider struct {
	mu    sync.Mutex
	calls []provider.GenerateRequest
	fn    func(ctx context.Context, callIdx int, req provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error)
}

func (p *scriptProvider) ContextWindow(_ string) int { return 128_000 }

func (p *scriptProvider) GenerateStream(ctx context.Context, req provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	p.mu.Lock()
	idx := len(p.calls)
	p.calls = append(p.calls, req)
	fn := p.fn
	p.mu.Unlock()
	return fn(ctx, idx, req, cb)
}

func newTestAdapter(t *testing.T, prov provider.Provider, ptyRunner func(context.Context, adapter.AttachPTYReq, *store.SessionStore) error) (*native.Adapter, *store.DaemonStore, string) {
	t.Helper()
	dir := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Model = "replay/test-model"

	adp, err := native.New(native.Config{
		Store:       ds,
		Provider:    prov,
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(dir, "sessions"),
		LeaseTTL:    2 * time.Second,
		PTYRunner:   ptyRunner,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = adp.Close() })
	return adp, ds, dir
}

func TestNativeDescriptorAndSpecCompileEndToEnd(t *testing.T) {
	desc := native.Descriptor()
	if desc.HarnessID != "tawl-native" || desc.LoopLocation != adapter.LoopLocationControlPlane {
		t.Fatalf("unexpected descriptor: %+v", desc)
	}
	if err := desc.Validate(); err != nil {
		t.Fatalf("descriptor validate: %v", err)
	}
	specDesc := spec.TawlNativeDescriptor()
	if specDesc.HarnessID != desc.HarnessID || len(specDesc.Slots) != len(desc.Slots) {
		t.Fatalf("spec.TawlNativeDescriptor mismatch: %+v vs %+v", specDesc, desc)
	}

	// End-to-end: spec.Compile -> native.Adapter workspace_policy enforcement.
	workDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(workDir, "readonly"), 0o755)
	_ = os.MkdirAll(filepath.Join(workDir, ".secrets"), 0o755)
	_ = os.WriteFile(filepath.Join(workDir, "readonly", "cfg.txt"), []byte("keep-me"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, ".secrets", "tok.txt"), []byte("secret"), 0o600)

	customSpec := spec.IndexedSpec{
		Ref:  "spec:guarded@123456",
		Name: "guarded",
		Hash: "123456",
		Spec: spec.AgentSpec{
			Metadata: spec.Metadata{Name: "guarded"},
			Execution: spec.ExecutionContract{
				Harnesses:    []string{"tawl-native"},
				DefaultModel: "replay/test-model",
				MinIsolation: "I0",
				ContextPolicy: spec.ContextPolicy{
					ReportCapBytes:      2048,
					OutputCapShellBytes: 512,
				},
				WorkspacePolicy: spec.WorkspacePolicy{
					ROPaths:     []string{"readonly/"},
					DeniedPaths: []string{".secrets/"},
				},
			},
			Payload: spec.OpaquePayload{
				PermissionMode: "bypassPermissions",
				Trimmed:        true,
				Tools: spec.ToolPolicy{
					Allow: []string{"read", "write", "edit"},
					Deny:  []string{"bash"},
				},
			},
		},
	}

	compiled, err := spec.Compile(customSpec, native.Descriptor(), spec.BoundedOverrides{}, spec.CompileOptions{StrictSecurity: true})
	if err != nil {
		t.Fatalf("spec.Compile: %v", err)
	}
	if len(compiled.Gaps) != 0 {
		t.Fatalf("expected 0 policy gaps on tawl-native, got %+v", compiled.Gaps)
	}

	var toolResults []string
	prov := &scriptProvider{
		fn: func(_ context.Context, callIdx int, req provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
			switch callIdx {
			case 0:
				return provider.GenerateResult{
					Parts: []store.MessagePart{
						{FunctionCall: &store.FunctionCall{ID: "c_ro", Name: "write", Args: json.RawMessage(`{"path":"readonly/cfg.txt","content":"bad"}`)}},
						{FunctionCall: &store.FunctionCall{ID: "c_den", Name: "read", Args: json.RawMessage(`{"path":".secrets/tok.txt"}`)}},
						{FunctionCall: &store.FunctionCall{ID: "c_bash", Name: "bash", Args: json.RawMessage(`{"command":"echo pwn"}`)}},
					},
					InputTokens: 200, OutputTokens: 20, CostUSD: 0.0005,
				}, nil
			default:
				for _, m := range req.Messages {
					for _, p := range m.Parts {
						if p.FunctionResponse != nil {
							toolResults = append(toolResults, fmt.Sprintf("%s:%v", p.FunctionResponse.Name, p.FunctionResponse.Response["output"]))
						}
					}
				}
				txt := "DONE_" + strings.Repeat("A", 3500) + "_END"
				if cb.OnTextDelta != nil {
					cb.OnTextDelta(txt)
				}
				return provider.GenerateResult{
					Parts: []store.MessagePart{{Text: txt}},
					InputTokens: 400, CachedTokens: 360, OutputTokens: 50, CostUSD: 0.0004,
				}, nil
			}
		},
	}

	adp, _, _ := newTestAdapter(t, prov, nil)
	ctx := context.Background()
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agt-pol",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   compiled.Profile,
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	if adp.OpenStoreCount() != 1 {
		t.Fatalf("expected 1 open store, got %d", adp.OpenStoreCount())
	}

	sink := &collectingSink{}
	out, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agt-pol",
		TaskID:  "tsk-pol",
		Prompt:  "test all policies",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask failed: out=%+v err=%v", out, err)
	}
	// Report cap <= 2048 enforced!
	if !out.ReportTruncated || len(out.Report) > 2048 {
		t.Fatalf("expected ReportCapBytes=2048 truncation, got len=%d trunc=%v", len(out.Report), out.ReportTruncated)
	}
	// RO file untouched!
	roData, _ := os.ReadFile(filepath.Join(workDir, "readonly", "cfg.txt"))
	if string(roData) != "keep-me" {
		t.Fatalf("RO file was mutated: %q", string(roData))
	}
	// All 3 policy violations rejected at tool boundary!
	joined := strings.Join(toolResults, "\n")
	if !strings.Contains(joined, "read-only by workspace_policy") ||
		!strings.Contains(joined, "denied by workspace_policy") ||
		!strings.Contains(joined, "disallowed by policy") {
		t.Fatalf("expected all 3 policy errors in tool responses, got:\n%s", joined)
	}

	// Sleep drops open stores to 0 cleanly!
	if err := adp.Sleep(ctx, "agt-pol"); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	if adp.OpenStoreCount() != 0 {
		t.Fatalf("expected 0 open stores after Sleep, got %d", adp.OpenStoreCount())
	}
}

func TestNativeLifecycleSleepResumeDeltaCostWatermarkResetAndFork(t *testing.T) {
	workDir := t.TempDir()
	prov := &scriptProvider{
		fn: func(_ context.Context, _ int, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
			var allText strings.Builder
			for _, m := range req.Messages {
				for _, p := range m.Parts {
					allText.WriteString(p.Text + "\n")
				}
			}
			txt := allText.String()
			reply := "ACK"
			if strings.Contains(txt, "RECALL") {
				if strings.Contains(txt, "CANARY-42") {
					reply = "RECALLED:CANARY-42"
				} else {
					reply = "RECALLED:NONE"
				}
			} else if strings.Contains(txt, "REMEMBER:CANARY-42") {
				reply = "STORED:CANARY-42"
			}
			return provider.GenerateResult{
				Parts:        []store.MessagePart{{Text: reply}},
				InputTokens:  1000,
				CachedTokens: 900,
				OutputTokens: 20,
				CostUSD:      0.0010,
			}, nil
		},
	}

	adp, ds, _ := newTestAdapter(t, prov, nil)
	ctx := context.Background()

	// Resume nonexistent session must fail!
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agt-missing",
		NativeSessionID: "does-not-exist",
		WorkDir:         workDir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          adapter.PolicyProfile{PermissionMode: "bypassPermissions", Trimmed: true},
	}); err == nil {
		t.Fatalf("expected WakeModeResume on nonexistent session to fail")
	}

	resp1, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agt-1",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{PermissionMode: "bypassPermissions", Trimmed: true},
	})
	if err != nil {
		t.Fatalf("StartOrWake fresh: %v", err)
	}

	// Lease contention: another holder on same sessionKey must fail with ErrLeaseHeld!
	if _, err := ds.AcquireSessionLease(resp1.SessionKey, "other-holder", "headless", time.Minute, time.Now().UTC()); !errors.Is(err, store.ErrLeaseHeld) {
		t.Fatalf("expected ErrLeaseHeld for competing holder, got %v", err)
	}

	sink1 := &collectingSink{}
	out1, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-1", TaskID: "t1", Prompt: "REMEMBER:CANARY-42"}, sink1)
	if err != nil || out1.UsageDelta.CostUSD < 0.0009 || out1.UsageDelta.CostUSD > 0.0011 {
		t.Fatalf("Turn 1 unexpected: out=%+v err=%v", out1, err)
	}

	// Sleep -> 0 open stores, lease released.
	if err := adp.Sleep(ctx, "agt-1"); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	if adp.OpenStoreCount() != 0 {
		t.Fatalf("expected 0 open stores after Sleep, got %d", adp.OpenStoreCount())
	}

	// Fork while sleeping creates independent copy without mutating source.
	forkResp, err := adp.Fork(ctx, adapter.ForkReq{
		SourceNativeID: resp1.NativeSessionID,
		TargetNativeID: "fork-branch-1",
		WorkDir:        workDir,
	})
	if err != nil || forkResp.NativeSessionID != "fork-branch-1" {
		t.Fatalf("Fork: resp=%+v err=%v", forkResp, err)
	}

	// Resume original -> recall works AND delta cost is exact (no double count!).
	resp2, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agt-1",
		NativeSessionID: resp1.NativeSessionID,
		WorkDir:         workDir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          adapter.PolicyProfile{PermissionMode: "bypassPermissions", Trimmed: true},
	})
	if err != nil || !resp2.Resumed {
		t.Fatalf("StartOrWake resume: resp=%+v err=%v", resp2, err)
	}
	out2, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-1", TaskID: "t2", Prompt: "RECALL"}, &collectingSink{})
	if err != nil || !strings.Contains(out2.Report, "CANARY-42") {
		t.Fatalf("expected recall after resume, got out=%+v err=%v", out2, err)
	}
	if out2.UsageDelta.CostUSD < 0.0009 || out2.UsageDelta.CostUSD > 0.0011 {
		t.Fatalf("expected exact delta cost ~0.0010 (no double count), got %f", out2.UsageDelta.CostUSD)
	}

	// Simulate watermark reset (stored watermark > session cumulative total) -> emits C6 cost.watermark_reset!
	if _, _, err := ds.RecordCumulativeCost(native.HarnessID, resp1.NativeSessionID, 9.99, time.Now().UTC()); err != nil {
		t.Fatalf("seed watermark: %v", err)
	}
	sinkReset := &collectingSink{}
	out3, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-1", TaskID: "t3", Prompt: "RECALL"}, sinkReset)
	if err != nil || out3.Status != adapter.TaskCompleted {
		t.Fatalf("Turn 3 failed: out=%+v err=%v", out3, err)
	}
	sawReset := false
	for _, ev := range sinkReset.Events() {
		if ev.Type == "cost.watermark_reset" && ev.Trusted {
			sawReset = true
		}
	}
	if !sawReset {
		t.Fatalf("expected cost.watermark_reset C6 event, got %+v", sinkReset.Events())
	}

	// Resume forked branch independently -> recalls CANARY-42 cleanly!
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agt-fork",
		NativeSessionID: "fork-branch-1",
		WorkDir:         workDir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          adapter.PolicyProfile{PermissionMode: "bypassPermissions", Trimmed: true},
	}); err != nil {
		t.Fatalf("StartOrWake fork: %v", err)
	}
	outFork, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-fork", TaskID: "tf1", Prompt: "RECALL"}, nil)
	if err != nil || !strings.Contains(outFork.Report, "CANARY-42") {
		t.Fatalf("fork recall failed: out=%+v err=%v", outFork, err)
	}
}

func TestNativeSteerInterruptPermissionAndAttachPTY(t *testing.T) {
	workDir := t.TempDir()
	step1Started := make(chan struct{})
	releaseStep1 := make(chan struct{})

	prov := &scriptProvider{
		fn: func(ctx context.Context, _ int, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
			var lastPrompt string
			var curTurnText strings.Builder
			hasToolResAfterPrompt := false
			for _, m := range req.Messages {
				if m.Role == "user" {
					for _, p := range m.Parts {
						if p.Text != "" && !strings.Contains(p.Text, "<user_steer") {
							lastPrompt = p.Text
							curTurnText.Reset()
							hasToolResAfterPrompt = false
						}
						if p.Text != "" {
							curTurnText.WriteString(p.Text + "\n")
						}
						if p.FunctionResponse != nil {
							hasToolResAfterPrompt = true
							curTurnText.WriteString(fmt.Sprintf("TOOLRES:%v\n", p.FunctionResponse.Response["output"]))
						}
					}
				}
			}
			turnBody := curTurnText.String()
			switch {
			case strings.Contains(lastPrompt, "STEER_TEST") && !hasToolResAfterPrompt:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{FunctionCall: &store.FunctionCall{
						ID:   "c_steer",
						Name: "bash",
						Args: json.RawMessage(`{"command":"sleep 0.15; echo STEP1_OK"}`),
					}}},
					InputTokens: 200, OutputTokens: 20, CostUSD: 0.0003,
				}, nil
			case strings.Contains(lastPrompt, "STEER_TEST") && hasToolResAfterPrompt:
				if strings.Contains(turnBody, "MIDTURN_STEER_99") {
					return provider.GenerateResult{Parts: []store.MessagePart{{Text: "STEER_OK:MIDTURN_STEER_99"}}, InputTokens: 300, CachedTokens: 270, OutputTokens: 20, CostUSD: 0.0002}, nil
				}
				return provider.GenerateResult{Parts: []store.MessagePart{{Text: "NO_STEER"}}, InputTokens: 300, CachedTokens: 270, OutputTokens: 20, CostUSD: 0.0002}, nil
			case strings.Contains(lastPrompt, "INT_TEST"):
				select {
				case <-step1Started:
				default:
					close(step1Started)
				}
				select {
				case <-ctx.Done():
					return provider.GenerateResult{}, ctx.Err()
				case <-releaseStep1:
					return provider.GenerateResult{Parts: []store.MessagePart{{Text: "UNINTERRUPTED"}}}, nil
				}
			case strings.Contains(lastPrompt, "PERM_TEST") && !hasToolResAfterPrompt:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{FunctionCall: &store.FunctionCall{
						ID:   "c_perm",
						Name: "bash",
						Args: json.RawMessage(`{"command":"echo APPROVED_BASH"}`),
					}}},
					InputTokens: 100, OutputTokens: 15, CostUSD: 0.0002,
				}, nil
			case strings.Contains(lastPrompt, "PERM_TEST") && hasToolResAfterPrompt:
				return provider.GenerateResult{Parts: []store.MessagePart{{Text: "AFTER_PERM:" + turnBody}}, InputTokens: 150, OutputTokens: 15, CostUSD: 0.0002}, nil
			default:
				return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ALIVE_OK"}}, InputTokens: 100, OutputTokens: 10, CostUSD: 0.0001}, nil
			}
		},
	}

	ptyCalled := false
	adp, _, _ := newTestAdapter(t, prov, func(_ context.Context, req adapter.AttachPTYReq, sess *store.SessionStore) error {
		ptyCalled = true
		if sess == nil || req.NativeSessionID == "" {
			return fmt.Errorf("expected open session store in PTYRunner")
		}
		return nil
	})
	ctx := context.Background()

	// 1. Steer + D2.8 active-turn guard.
	resp, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agt-ctl",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{PermissionMode: "bypassPermissions", Trimmed: true},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var fuErr, parkErr, steerErr error
	var steerOnce sync.Once
	steerSink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				steerOnce.Do(func() {
					fuErr = adp.Deliver(ctx, adapter.DeliverReq{AgentID: "agt-ctl", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "blocked"})
					parkErr = adp.Deliver(ctx, adapter.DeliverReq{AgentID: "agt-ctl", Mode: adapter.ModePark, Urgency: adapter.UrgencyPassive, Body: "blocked"})
					steerErr = adp.Deliver(ctx, adapter.DeliverReq{AgentID: "agt-ctl", Mode: adapter.ModeSteer, Urgency: adapter.UrgencyImmediate, Body: "MIDTURN_STEER_99"})
				})
			}
		},
	}
	outSteer, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-ctl", TaskID: "t-steer", Prompt: "STEER_TEST"}, steerSink)
	if err != nil || !strings.Contains(outSteer.Report, "STEER_OK:MIDTURN_STEER_99") {
		t.Fatalf("steer failed: out=%+v err=%v", outSteer, err)
	}
	if !errors.Is(fuErr, adapter.ErrTurnActive) || !errors.Is(parkErr, adapter.ErrTurnActive) || steerErr != nil {
		t.Fatalf("D2.8 guard mismatch: fu=%v park=%v steer=%v", fuErr, parkErr, steerErr)
	}

	// 2. Fenced Interrupt (stale turn no-op, active turn cancels, worker stays alive!).
	intDone := make(chan adapter.TaskOutcome, 1)
	go func() {
		o, _ := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-ctl", TaskID: "t-int", Prompt: "INT_TEST"}, nil)
		intDone <- o
	}()
	<-step1Started
	// Stale expectedTurn (999 != 2) must be no-op!
	if err := adp.Interrupt(ctx, "agt-ctl", 999); err != nil {
		t.Fatalf("stale Interrupt: %v", err)
	}
	select {
	case o := <-intDone:
		t.Fatalf("stale Interrupt should not have canceled turn: %+v", o)
	case <-time.After(40 * time.Millisecond):
	}
	// Matching expectedTurn (2) interrupts cleanly!
	if err := adp.Interrupt(ctx, "agt-ctl", 2); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	intOut := <-intDone
	if intOut.Status != adapter.TaskCanceled {
		t.Fatalf("expected TaskCanceled after Interrupt, got %+v", intOut)
	}
	// Worker stays awake for subsequent turn!
	afterOut, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-ctl", TaskID: "t-after", Prompt: "PING"}, nil)
	if err != nil || !strings.Contains(afterOut.Report, "ALIVE_OK") {
		t.Fatalf("worker did not stay alive after Interrupt: out=%+v err=%v", afterOut, err)
	}

	// 3. AttachPTY stops headless worker cleanly, acquires pty lease, runs PTYRunner, and drops open stores to 0!
	if err := adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agt-ctl",
		NativeSessionID: resp.NativeSessionID,
		SessionKey:      resp.SessionKey,
		WorkDir:         workDir,
	}); err != nil {
		t.Fatalf("AttachPTY: %v", err)
	}
	if !ptyCalled || adp.OpenStoreCount() != 0 {
		t.Fatalf("expected ptyCalled=true and 0 open stores, got pty=%v open=%d", ptyCalled, adp.OpenStoreCount())
	}

	// 4. PermissionPrompt + RespondPermission ("default" mode blocks on bash and resumes on approval).
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agt-perm",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{PermissionMode: "default", Trimmed: true},
	}); err != nil {
		t.Fatalf("StartOrWake perm: %v", err)
	}
	permSink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "agent.blocked" {
				reqID, _ := ev.Payload["request_id"].(string)
				go func() {
					_ = adp.RespondPermission(ctx, adapter.PermissionDecision{
						AgentID:   "agt-perm",
						RequestID: reqID,
						Behavior:  adapter.PermissionAllow,
					})
				}()
			}
		},
	}
	outPerm, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-perm", TaskID: "t-perm", Prompt: "PERM_TEST"}, permSink)
	if err != nil || !strings.Contains(outPerm.Report, "APPROVED_BASH") {
		t.Fatalf("permission approval flow failed: out=%+v err=%v", outPerm, err)
	}
	sawBlocked, sawResumed := false, false
	for _, ev := range permSink.Events() {
		if ev.Type == "agent.blocked" {
			sawBlocked = true
		}
		if ev.Type == "agent.resumed" {
			sawResumed = true
		}
	}
	if !sawBlocked || !sawResumed {
		t.Fatalf("expected agent.blocked and agent.resumed C6 events, got blocked=%v resumed=%v", sawBlocked, sawResumed)
	}
	if err := adp.RespondPermission(ctx, adapter.PermissionDecision{
		AgentID:   "agt-perm",
		RequestID: "unknown-id",
		Behavior:  adapter.PermissionDeny,
	}); !errors.Is(err, adapter.ErrPermissionNotFound) {
		t.Fatalf("expected ErrPermissionNotFound, got %v", err)
	}
}

func TestNativeLeaseLossTearsDownWorkerAndClosesSessionDB(t *testing.T) {
	dir := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	prov := &scriptProvider{
		fn: func(_ context.Context, _ int, _ provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "OK"}}}, nil
		},
	}

	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Model = "replay/test-model"

	adp, err := native.New(native.Config{
		Store:       ds,
		Provider:    prov,
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(dir, "sessions"),
		LeaseTTL:    120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	defer func() { _ = adp.Close() }()

	ctx := context.Background()
	resp, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agt-lease-loss",
		WorkDir:  t.TempDir(),
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{PermissionMode: "bypassPermissions", Trimmed: true},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	if adp.OpenStoreCount() != 1 {
		t.Fatalf("expected 1 open store, got %d", adp.OpenStoreCount())
	}

	// Simulate lease expiry takeover by another holder using a future clock.
	if _, err := ds.AcquireSessionLease(resp.SessionKey, "replacement-holder", "headless", time.Minute, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("steal expired lease: %v", err)
	}

	// Wait for background renewer to detect ErrLeaseLost, close session.db, and drop worker.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if adp.OpenStoreCount() == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if adp.OpenStoreCount() != 0 {
		t.Fatalf("expected OpenStoreCount() == 0 after ErrLeaseLost, got %d", adp.OpenStoreCount())
	}
	if _, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-lease-loss", TaskID: "t1", Prompt: "hi"}, nil); !errors.Is(err, adapter.ErrNotAwake) {
		t.Fatalf("expected ErrNotAwake after lease loss teardown, got %v", err)
	}
}
