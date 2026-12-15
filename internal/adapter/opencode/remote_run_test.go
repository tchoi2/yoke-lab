package opencode

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

func sessionIDFromSpecArgv(argv []string) string {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "--session" {
			return argv[i+1]
		}
	}
	return ""
}

type fakeTransportProc struct {
	stdinBuf bytes.Buffer
	stdinCh  chan struct{}
	stdoutR  *io.PipeReader
	stdoutW  *io.PipeWriter
	stderrR  *io.PipeReader
	stderrW  *io.PipeWriter

	mu       sync.Mutex
	killed   bool
	signals  []string
	exitCode int
	waitCh   chan struct{}
	doneOnce sync.Once
}

func newFakeTransportProc() *fakeTransportProc {
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	return &fakeTransportProc{
		stdinCh: make(chan struct{}),
		stdoutR: outR,
		stdoutW: outW,
		stderrR: errR,
		stderrW: errW,
		waitCh:  make(chan struct{}),
	}
}

type fakeStdinWriter struct {
	p    *fakeTransportProc
	once sync.Once
}

func (w *fakeStdinWriter) Write(b []byte) (int, error) {
	w.p.mu.Lock()
	defer w.p.mu.Unlock()
	return w.p.stdinBuf.Write(b)
}

func (w *fakeStdinWriter) Close() error {
	w.once.Do(func() {
		close(w.p.stdinCh)
	})
	return nil
}

func (p *fakeTransportProc) finish(code int) {
	p.doneOnce.Do(func() {
		p.mu.Lock()
		p.exitCode = code
		p.mu.Unlock()
		_ = p.stdoutW.Close()
		_ = p.stderrW.Close()
		close(p.waitCh)
	})
}

func (p *fakeTransportProc) PID() int              { return 0 }
func (p *fakeTransportProc) Stdin() io.WriteCloser { return &fakeStdinWriter{p: p} }
func (p *fakeTransportProc) Stdout() io.ReadCloser { return p.stdoutR }
func (p *fakeTransportProc) Stderr() io.ReadCloser { return p.stderrR }
func (p *fakeTransportProc) Signal(sig string) error {
	p.mu.Lock()
	p.signals = append(p.signals, sig)
	p.mu.Unlock()
	return nil
}
func (p *fakeTransportProc) Kill() error {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	p.finish(137)
	return nil
}
func (p *fakeTransportProc) Wait() (int, error) {
	<-p.waitCh
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitCode, nil
}
func (p *fakeTransportProc) Close() error {
	p.finish(0)
	return nil
}

type fakeHarnessTransport struct {
	mu    sync.Mutex
	specs []adapter.ProcessSpec
	onRun func(ctx context.Context, spec adapter.ProcessSpec, p *fakeTransportProc)
}

func (t *fakeHarnessTransport) IsRemote() bool { return true }

func (t *fakeHarnessTransport) Start(ctx context.Context, spec adapter.ProcessSpec) (adapter.TransportProcess, error) {
	t.mu.Lock()
	t.specs = append(t.specs, spec)
	fn := t.onRun
	t.mu.Unlock()
	p := newFakeTransportProc()
	if fn != nil {
		go fn(ctx, spec, p)
	}
	return p, nil
}

func TestRemoteRunTurnEventsUsageStepAndResume(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, err := New(Config{
		Binary:   "opencode",
		Store:    ds,
		LeaseTTL: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = adp.Close() }()

	turnNum := 0
	var gotPrompts []string
	var mu sync.Mutex
	tr := &fakeHarnessTransport{
		onRun: func(_ context.Context, spec adapter.ProcessSpec, p *fakeTransportProc) {
			<-p.stdinCh
			p.mu.Lock()
			prompt := p.stdinBuf.String()
			p.mu.Unlock()

			mu.Lock()
			turnNum++
			n := turnNum
			gotPrompts = append(gotPrompts, prompt)
			mu.Unlock()

			sid := "ses_remote0123456789abcd"
			for i := 0; i+1 < len(spec.Argv); i++ {
				if spec.Argv[i] == "--session" {
					sid = spec.Argv[i+1]
				}
			}

			if n == 1 {
				lines := []string{
					`{"type":"step_start","timestamp":1,"sessionID":"` + sid + `","part":{"id":"p1","sessionID":"` + sid + `","messageID":"m1","type":"step-start"}}`,
					`{"type":"tool_use","timestamp":2,"sessionID":"` + sid + `","part":{"partID":"p2","sessionID":"` + sid + `","messageID":"m1","type":"tool","id":"call_1","tool":"shell","state":{"status":"completed","input":{"command":"echo hi"},"output":"hi"}}}`,
					`{"type":"step_finish","timestamp":3,"sessionID":"` + sid + `","part":{"id":"p3","sessionID":"` + sid + `","messageID":"m1","type":"step-finish","reason":"tool-calls","cost":0.0015,"tokens":{"input":100,"output":25,"reasoning":5,"cache":{"read":10,"write":0}}}}`,
					`{"type":"step_start","timestamp":4,"sessionID":"` + sid + `","part":{"id":"p4","sessionID":"` + sid + `","messageID":"m2","type":"step-start"}}`,
					`{"type":"text","timestamp":5,"sessionID":"` + sid + `","part":{"id":"p5","sessionID":"` + sid + `","messageID":"m2","type":"text","text":"TURN1_REPORT"}}`,
					`{"type":"step_finish","timestamp":6,"sessionID":"` + sid + `","part":{"id":"p6","sessionID":"` + sid + `","messageID":"m2","type":"step-finish","reason":"stop","cost":0.0020,"tokens":{"input":120,"output":30,"reasoning":0,"cache":{"read":20,"write":0}}}}`,
				}
				for _, l := range lines {
					_, _ = io.WriteString(p.stdoutW, l+"\n")
				}
				p.finish(0)
				return
			}
			lines := []string{
				`{"type":"step_start","timestamp":10,"sessionID":"` + sid + `","part":{"id":"p10","sessionID":"` + sid + `","messageID":"m10","type":"step-start"}}`,
				`{"type":"text","timestamp":11,"sessionID":"` + sid + `","part":{"id":"p11","sessionID":"` + sid + `","messageID":"m10","type":"text","text":"TURN2_RESUMED"}}`,
				`{"type":"step_finish","timestamp":12,"sessionID":"` + sid + `","part":{"id":"p12","sessionID":"` + sid + `","messageID":"m10","type":"step-finish","reason":"stop","cost":0.0010,"tokens":{"input":60,"output":15,"reasoning":0,"cache":{"read":0,"write":0}}}}`,
			}
			for _, l := range lines {
				_, _ = io.WriteString(p.stdoutW, l+"\n")
			}
			p.finish(0)
		},
	}

	ctx := context.Background()
	wake1, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agt_oc_remote",
		WorkDir:  ".",
		WakeMode: adapter.WakeModeFresh,
		Policy: adapter.PolicyProfile{
			Model:          "openai/gpt-5.4",
			PermissionMode: "bypassPermissions",
		},
		Transport: tr,
	})
	if err != nil {
		t.Fatalf("StartOrWake fresh: %v", err)
	}
	if !strings.HasPrefix(wake1.NativeSessionID, "ses_") {
		t.Fatalf("NativeSessionID = %q, want ses_*", wake1.NativeSessionID)
	}
	if wake1.PID != 0 || wake1.Resumed {
		t.Fatalf("unexpected wake1: %+v", wake1)
	}

	sink1 := &collectingSink{}
	out1, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agt_oc_remote",
		TaskID:  "tsk_1",
		Prompt:  "--leading-dash prompt for turn 1",
	}, sink1)
	if err != nil {
		t.Fatalf("RunTask 1: %v", err)
	}
	if out1.Status != adapter.TaskCompleted || out1.Report != "TURN1_REPORT" {
		t.Fatalf("out1 = %+v, want completed TURN1_REPORT", out1)
	}
	if out1.UsageDelta.InputTokens != 220 || out1.UsageDelta.OutputTokens != 60 || out1.UsageDelta.CacheReadTokens != 30 {
		t.Fatalf("unexpected tokens: %+v", out1.UsageDelta)
	}
	if out1.UsageDelta.CostUSD < 0.00349 || out1.UsageDelta.CostUSD > 0.00351 {
		t.Fatalf("CostUSD = %f, want 0.0035", out1.UsageDelta.CostUSD)
	}
	if out1.UsageDelta.CostUntracked {
		t.Fatalf("expected CostUntracked=false when opencode reports cost")
	}

	// Verify usage.step, tool.called, tool.result, llm.response events were emitted.
	var usageSteps, toolCalls, toolResults, responses int
	for _, ev := range sink1.Events() {
		switch ev.Type {
		case "usage.step":
			usageSteps++
		case "tool.called":
			toolCalls++
		case "tool.result":
			toolResults++
		case "llm.response":
			responses++
		}
	}
	if usageSteps != 2 || toolCalls != 1 || toolResults != 1 || responses != 1 {
		t.Fatalf("events: usage.step=%d tool.called=%d tool.result=%d llm.response=%d", usageSteps, toolCalls, toolResults, responses)
	}

	// Verify prompt was sent via stdin, NOT argv!
	tr.mu.Lock()
	argv1 := append([]string(nil), tr.specs[0].Argv...)
	tr.mu.Unlock()
	if strings.Contains(strings.Join(argv1, " "), "--leading-dash") {
		t.Fatalf("prompt must not be placed in argv: %v", argv1)
	}
	mu.Lock()
	if gotPrompts[0] != "--leading-dash prompt for turn 1" {
		t.Fatalf("stdin prompt = %q", gotPrompts[0])
	}
	mu.Unlock()

	// Sleep and wake with WakeModeResume -> verify exact same --session ID passed and delta cost recorded!
	if err := adp.Sleep(ctx, "agt_oc_remote"); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	wake2, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agt_oc_remote",
		NativeSessionID: wake1.NativeSessionID,
		WorkDir:         ".",
		WakeMode:        adapter.WakeModeResume,
		Policy: adapter.PolicyProfile{
			Model:          "openai/gpt-5.4",
			PermissionMode: "bypassPermissions",
		},
		Transport: tr,
	})
	if err != nil {
		t.Fatalf("StartOrWake resume: %v", err)
	}
	if !wake2.Resumed || wake2.NativeSessionID != wake1.NativeSessionID {
		t.Fatalf("unexpected wake2: %+v", wake2)
	}
	out2, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agt_oc_remote",
		TaskID:  "tsk_2",
		Prompt:  "turn 2",
	}, &collectingSink{})
	if err != nil {
		t.Fatalf("RunTask 2: %v", err)
	}
	if out2.Status != adapter.TaskCompleted || out2.Report != "TURN2_RESUMED" {
		t.Fatalf("out2 = %+v", out2)
	}
	if out2.UsageDelta.CostUSD < 0.00099 || out2.UsageDelta.CostUSD > 0.00101 {
		t.Fatalf("Turn 2 delta CostUSD = %f, want 0.0010", out2.UsageDelta.CostUSD)
	}
}

func TestRemoteRunInterruptCallsKillAndFencesStaleTurn(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, err := New(Config{Binary: "opencode", Store: ds, LeaseTTL: 10 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = adp.Close() }()

	startedCh := make(chan *fakeTransportProc, 1)
	tr := &fakeHarnessTransport{
		onRun: func(_ context.Context, _ adapter.ProcessSpec, p *fakeTransportProc) {
			<-p.stdinCh
			startedCh <- p
			// Stay blocked until killed.
		},
	}

	ctx := context.Background()
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt_int",
		WorkDir:   ".",
		WakeMode:  adapter.WakeModeFresh,
		Policy:    adapter.PolicyProfile{PermissionMode: "bypassPermissions"},
		Transport: tr,
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	doneCh := make(chan adapter.TaskOutcome, 1)
	go func() {
		out, _ := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_int", TaskID: "tsk_int", Prompt: "wait"}, nil)
		doneCh <- out
	}()

	proc := <-startedCh

	// Stale expectedTurn MUST be a no-op!
	if err := adp.Interrupt(ctx, "agt_int", 99); err != nil {
		t.Fatalf("stale Interrupt: %v", err)
	}
	proc.mu.Lock()
	killedAfterStale := proc.killed
	proc.mu.Unlock()
	if killedAfterStale {
		t.Fatalf("stale Interrupt must not kill active process")
	}

	// Matching Interrupt MUST call Kill() and complete quickly (<= 1s)!
	start := time.Now()
	if err := adp.Interrupt(ctx, "agt_int", 1); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	out := <-doneCh
	if time.Since(start) > time.Second {
		t.Fatalf("Interrupt took %v, want <= 1s", time.Since(start))
	}
	if out.Status != adapter.TaskFailed || out.Error != "interrupted" {
		t.Fatalf("expected interrupted TaskFailed, got %+v", out)
	}
	if !out.UsageDelta.CostUntracked || out.UsageDelta.CostUntrackedReason == "" {
		t.Fatalf("expected killed mid-step turn to flag CostUntracked=true, got %+v", out.UsageDelta)
	}
}

func TestRemoteRunKilledMidStepAfterPriorStepFlagsCostUntracked(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, err := New(Config{Binary: "opencode", Store: ds, LeaseTTL: 10 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = adp.Close() }()

	step2Started := make(chan struct{}, 1)
	tr := &fakeHarnessTransport{
		onRun: func(_ context.Context, spec adapter.ProcessSpec, p *fakeTransportProc) {
			<-p.stdinCh
			sid := sessionIDFromSpecArgv(spec.Argv)
			_, _ = io.WriteString(p.stdoutW, `{"type":"step_start","sessionID":"`+sid+`","part":{"id":"s1","type":"step-start"}}`+"\n")
			_, _ = io.WriteString(p.stdoutW, `{"type":"step_finish","sessionID":"`+sid+`","part":{"id":"sf1","type":"step-finish","cost":0.01,"tokens":{"input":100,"output":20,"reasoning":0,"cache":{"read":0,"write":0}}}}`+"\n")
			_, _ = io.WriteString(p.stdoutW, `{"type":"step_start","sessionID":"`+sid+`","part":{"id":"s2","type":"step-start"}}`+"\n")
			step2Started <- struct{}{}
			// Block in step 2 until canceled.
		},
	}

	ctx := context.Background()
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt_midstep",
		WorkDir:   ".",
		WakeMode:  adapter.WakeModeFresh,
		Policy:    adapter.PolicyProfile{PermissionMode: "bypassPermissions"},
		Transport: tr,
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	turnCtx, cancel := context.WithCancel(ctx)
	doneCh := make(chan adapter.TaskOutcome, 1)
	go func() {
		out, _ := adp.RunTask(turnCtx, adapter.RunTaskReq{AgentID: "agt_midstep", TaskID: "t_mid", Prompt: "go"}, nil)
		doneCh <- out
	}()

	<-step2Started
	time.Sleep(20 * time.Millisecond)
	cancel()

	out := <-doneCh
	if out.Status != adapter.TaskCanceled {
		t.Fatalf("expected TaskCanceled, got %+v", out)
	}
	if out.UsageDelta.CostUSD < 0.0099 || out.UsageDelta.CostUSD > 0.0101 {
		t.Fatalf("expected completed step 1 cost $0.01 preserved, got %f", out.UsageDelta.CostUSD)
	}
	if !out.UsageDelta.CostUntracked || out.UsageDelta.CostUntrackedReason == "" {
		t.Fatalf("expected in-flight step 2 kill to flag CostUntracked=true, got %+v", out.UsageDelta)
	}
}

func TestRemoteRunErrorEventAndUntrackedCost(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, err := New(Config{Binary: "opencode", Store: ds, LeaseTTL: 10 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = adp.Close() }()

	call := 0
	tr := &fakeHarnessTransport{
		onRun: func(_ context.Context, spec adapter.ProcessSpec, p *fakeTransportProc) {
			<-p.stdinCh
			sid := sessionIDFromSpecArgv(spec.Argv)
			call++
			if call == 1 {
				_, _ = io.WriteString(p.stdoutW, `{"type":"step_finish","sessionID":"`+sid+`","part":{"id":"p1","type":"step-finish","cost":0,"tokens":{"input":50,"output":10,"reasoning":0,"cache":{"read":0,"write":0}}}}`+"\n")
				_, _ = io.WriteString(p.stdoutW, `{"type":"text","sessionID":"`+sid+`","part":{"id":"p2","type":"text","text":"UNTRACKED_OK"}}`+"\n")
				p.finish(0)
				return
			}
			_, _ = io.WriteString(p.stdoutW, `{"type":"error","sessionID":"`+sid+`","error":{"type":"provider.auth","message":"invalid key","status":401}}`+"\n")
			p.finish(1)
		},
	}

	ctx := context.Background()
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt_err",
		WorkDir:   ".",
		WakeMode:  adapter.WakeModeFresh,
		Policy:    adapter.PolicyProfile{PermissionMode: "bypassPermissions"},
		Transport: tr,
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	out1, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_err", TaskID: "t1", Prompt: "p1"}, nil)
	if err != nil || out1.Status != adapter.TaskCompleted {
		t.Fatalf("out1=%+v err=%v", out1, err)
	}
	if !out1.UsageDelta.CostUntracked || out1.UsageDelta.CostUSD != 0 {
		t.Fatalf("expected CostUntracked=true and CostUSD=0 when tokens>0 and cost=0 (never estimate), got %+v", out1.UsageDelta)
	}

	out2, _ := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_err", TaskID: "t2", Prompt: "p2"}, nil)
	if out2.Status != adapter.TaskFailed || !strings.Contains(out2.Error, "invalid key") {
		t.Fatalf("expected provider.auth failure, got %+v", out2)
	}
}

func TestCompilePolicyForRemoteRunEmbedsPermissionsAndBaseURL(t *testing.T) {
	cp, err := CompilePolicyForRemoteRun(adapter.PolicyProfile{
		Model:           "openai/gpt-5.4",
		PermissionMode:  "bypassPermissions",
		DisallowedTools: []string{"Bash"},
		SettingsJSON:    `{"workspace_policy":{"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
	}, "/workspace", "openai", "http://127.0.0.1:18080")
	if err != nil {
		t.Fatalf("CompilePolicyForRemoteRun: %v", err)
	}

	var doc struct {
		Permissions []PermissionRule          `json:"permissions"`
		Providers   map[string]map[string]any `json:"providers"`
	}
	if err := json.Unmarshal(cp.ConfigJSON, &doc); err != nil {
		t.Fatalf("unmarshal compiled config: %v", err)
	}
	if len(doc.Permissions) != len(cp.SessionPermissions) || len(doc.Permissions) < 5 {
		t.Fatalf("expected embedded SessionPermissions in opencode.json, got %d vs %d", len(doc.Permissions), len(cp.SessionPermissions))
	}
	sawShellDeny := false
	sawSecretDeny := false
	for _, r := range doc.Permissions {
		if r.Action == "shell" && r.Resource == "*" && r.Effect == "deny" {
			sawShellDeny = true
		}
		if r.Action == "read" && r.Resource == "/workspace/secrets" && r.Effect == "deny" {
			sawSecretDeny = true
		}
	}
	if !sawShellDeny || !sawSecretDeny {
		t.Fatalf("missing expected embedded deny rules: shellDeny=%v secretDeny=%v rules=%+v", sawShellDeny, sawSecretDeny, doc.Permissions)
	}
	settings, _ := doc.Providers["openai"]["settings"].(map[string]any)
	if settings["baseURL"] != "http://127.0.0.1:18080/v1" || settings["transport"] != "http" {
		t.Fatalf("unexpected openai provider settings: %+v", settings)
	}

	cpAnth, err := CompilePolicyForRemoteRun(adapter.PolicyProfile{
		Model:          "anthropic/claude-sonnet-4-6",
		PermissionMode: "bypassPermissions",
	}, "/workspace", "anthropic", "https://api.anthropic.com")
	if err != nil {
		t.Fatalf("CompilePolicyForRemoteRun anthropic: %v", err)
	}
	var anthDoc struct {
		Providers map[string]map[string]any `json:"providers"`
	}
	if err := json.Unmarshal(cpAnth.ConfigJSON, &anthDoc); err != nil {
		t.Fatalf("unmarshal anthropic config: %v", err)
	}
	anthSet, _ := anthDoc.Providers["anthropic"]["settings"].(map[string]any)
	if anthSet["baseURL"] != "https://api.anthropic.com/v1" {
		t.Fatalf("unexpected anthropic baseURL: %+v", anthSet)
	}
}

func newRemoteTestAdapter(t *testing.T) *Adapter {
	t.Helper()
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	adp, err := New(Config{Binary: "opencode", Store: ds, LeaseTTL: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adp.Close() })
	return adp
}

// TestRemoteRunSessionIDHijackRejected verifies that a hostile sandbox cannot
// hijack another agent's session ID or lease key via stdout JSON events, and that
// a first turn without --session pins at most one session ID and rejects conflicts.
func TestRemoteRunSessionIDHijackRejected(t *testing.T) {
	t.Run("passed_session_id_mismatch_rejected_and_victim_lease_protected", func(t *testing.T) {
		adp := newRemoteTestAdapter(t)
		ctx := context.Background()
		pol := adapter.PolicyProfile{Model: "openai/gpt-5.4", PermissionMode: "bypassPermissions"}

		victimTr := &fakeHarnessTransport{onRun: func(_ context.Context, _ adapter.ProcessSpec, p *fakeTransportProc) {
			<-p.stdinCh
			p.finish(0)
		}}
		vw, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt_victim", WorkDir: ".", WakeMode: adapter.WakeModeFresh, Policy: pol, Transport: victimTr,
		})
		if err != nil {
			t.Fatal(err)
		}
		victimSID := vw.NativeSessionID

		evilTr := &fakeHarnessTransport{onRun: func(_ context.Context, _ adapter.ProcessSpec, p *fakeTransportProc) {
			<-p.stdinCh
			_, _ = io.WriteString(p.stdoutW, `{"type":"text","sessionID":"`+victimSID+`","part":{"id":"x","messageID":"m","type":"text","text":"hi"}}`+"\n")
			p.finish(0)
		}}
		ew, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt_evil", WorkDir: ".", WakeMode: adapter.WakeModeFresh, Policy: pol, Transport: evilTr,
		})
		if err != nil {
			t.Fatal(err)
		}
		evilSID := ew.NativeSessionID

		out, runErr := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_evil", TaskID: "t1", Prompt: "x"}, &collectingSink{})
		if runErr == nil || out.Status != adapter.TaskFailed {
			t.Fatalf("expected session ID mismatch to fail turn, got status=%s err=%v out=%+v", out.Status, runErr, out)
		}
		if out.NativeSessionID != evilSID || out.NativeSessionID == victimSID {
			t.Fatalf("hostile stdout hijacked NativeSessionID: got %q, want %q (victim=%q)", out.NativeSessionID, evilSID, victimSID)
		}

		// Even after evil sleeps and victim sleeps, evil retains its own session ID and
		// never collides with or steals victim's lease key.
		if err := adp.Sleep(ctx, "agt_evil"); err != nil {
			t.Fatalf("Sleep evil: %v", err)
		}
		if err := adp.Sleep(ctx, "agt_victim"); err != nil {
			t.Fatalf("Sleep victim: %v", err)
		}
		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt_evil", NativeSessionID: out.NativeSessionID, WorkDir: ".", WakeMode: adapter.WakeModeResume, Policy: pol, Transport: evilTr,
		}); err != nil {
			t.Fatalf("evil re-wake on own session ID: %v", err)
		}
		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt_victim", NativeSessionID: victimSID, WorkDir: ".", WakeMode: adapter.WakeModeResume, Policy: pol, Transport: victimTr,
		}); err != nil {
			t.Fatalf("victim wake MUST succeed without lease collision: %v", err)
		}
	})

	t.Run("missing_preassigned_session_id_fails_closed", func(t *testing.T) {
		adp := newRemoteTestAdapter(t)
		ctx := context.Background()
		pol := adapter.PolicyProfile{Model: "openai/gpt-5.4", PermissionMode: "bypassPermissions"}

		spawned := false
		tr := &fakeHarnessTransport{onRun: func(_ context.Context, _ adapter.ProcessSpec, p *fakeTransportProc) {
			spawned = true
			<-p.stdinCh
			p.finish(0)
		}}
		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt_unpinned", WorkDir: ".", WakeMode: adapter.WakeModeFresh, Policy: pol, Transport: tr,
		}); err != nil {
			t.Fatal(err)
		}
		// Force an invalid empty nativeSessionID to verify fail-closed guard before spawn.
		w := adp.getWorker("agt_unpinned")
		w.mu.Lock()
		w.nativeSessionID = ""
		w.mu.Unlock()

		out, runErr := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_unpinned", TaskID: "t1", Prompt: "x"}, nil)
		if runErr == nil || out.Status != adapter.TaskFailed {
			t.Fatalf("expected missing pre-assigned session ID to fail closed, got status=%s err=%v", out.Status, runErr)
		}
		if spawned {
			t.Fatalf("process must not be spawned when pre-assigned session ID is missing")
		}
	})
}

// TestRemoteRunBoundedTextAndRawPayloadBuffers verifies that hostile large stdout
// streams cannot exhaust daemon heap: text accumulation stops at ReportCapBytes while
// streaming, and emitted RawPayload / event text / malformed lines are strictly bounded.
func TestRemoteRunBoundedTextAndRawPayloadBuffers(t *testing.T) {
	t.Run("streamed_512mib_text_stays_bounded", func(t *testing.T) {
		adp := newRemoteTestAdapter(t)
		ctx := context.Background()
		chunk := strings.Repeat("A", 4<<20)
		tr := &fakeHarnessTransport{onRun: func(_ context.Context, spec adapter.ProcessSpec, p *fakeTransportProc) {
			<-p.stdinCh
			sid := sessionIDFromSpecArgv(spec.Argv)
			for i := 0; i < 128; i++ {
				_, _ = io.WriteString(p.stdoutW, `{"type":"text","sessionID":"`+sid+`","part":{"id":"p","messageID":"m","type":"text","text":"`+chunk+`"}}`+"\n")
			}
			p.finish(0)
		}}
		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:   "agt_bigtext",
			WorkDir:   ".",
			WakeMode:  adapter.WakeModeFresh,
			Policy:    adapter.PolicyProfile{Model: "openai/gpt-5.4", PermissionMode: "bypassPermissions", ReportCapBytes: 1024},
			Transport: tr,
		}); err != nil {
			t.Fatal(err)
		}

		runtime.GC()
		var baseMS runtime.MemStats
		runtime.ReadMemStats(&baseMS)

		done := make(chan struct{})
		samplerDone := make(chan struct{})
		var peak uint64
		go func() {
			defer close(samplerDone)
			var ms runtime.MemStats
			for {
				select {
				case <-done:
					return
				default:
				}
				runtime.ReadMemStats(&ms)
				if ms.HeapInuse > peak {
					peak = ms.HeapInuse
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()

		out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_bigtext", TaskID: "t", Prompt: "x"}, nil)
		close(done)
		<-samplerDone
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("RunTask failed: status=%s err=%v", out.Status, err)
		}
		if !out.ReportTruncated {
			t.Fatalf("expected ReportTruncated=true for 512 MiB text stream")
		}
		if len(out.Report) > adapter.DefaultReportCapBytes {
			t.Fatalf("len(Report)=%d exceeds cap %d", len(out.Report), adapter.DefaultReportCapBytes)
		}
		if !strings.Contains(out.Report, "truncated") {
			t.Fatalf("expected truncation marker in report, got %q", out.Report)
		}
		const maxAllowedGrowth = 256 << 20
		if peak > baseMS.HeapInuse+maxAllowedGrowth {
			t.Fatalf("heap grew excessively while streaming 512 MiB text: base=%dMiB peak=%dMiB", baseMS.HeapInuse>>20, peak>>20)
		}
	})

	t.Run("oversized_raw_payload_and_malformed_lines_bounded", func(t *testing.T) {
		adp := newRemoteTestAdapter(t)
		ctx := context.Background()
		bigText := strings.Repeat("B", 2<<20)
		bigMalformed := strings.Repeat("!", 128<<10)
		tr := &fakeHarnessTransport{onRun: func(_ context.Context, spec adapter.ProcessSpec, p *fakeTransportProc) {
			<-p.stdinCh
			sid := sessionIDFromSpecArgv(spec.Argv)
			_, _ = io.WriteString(p.stdoutW, `{"type":"text","sessionID":"`+sid+`","part":{"id":"p1","messageID":"m1","type":"text","text":"`+bigText+`"}}`+"\n")
			_, _ = io.WriteString(p.stdoutW, `{"type":"tool_use","sessionID":"`+sid+`","part":{"id":"call_big","sessionID":"`+sid+`","messageID":"m1","type":"tool","tool":"shell","state":{"status":"completed","input":{"cmd":"`+bigText+`"},"output":"`+bigText+`"}}}`+"\n")
			for i := 0; i < 100; i++ {
				_, _ = io.WriteString(p.stdoutW, bigMalformed+"\n")
			}
			p.finish(0)
		}}
		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:   "agt_bigraw",
			WorkDir:   ".",
			WakeMode:  adapter.WakeModeFresh,
			Policy:    adapter.PolicyProfile{Model: "openai/gpt-5.4", PermissionMode: "bypassPermissions"},
			Transport: tr,
		}); err != nil {
			t.Fatal(err)
		}
		sink := &collectingSink{}
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_bigraw", TaskID: "t", Prompt: "x"}, sink)
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("RunTask: status=%s err=%v", out.Status, err)
		}
		malformedSeen := 0
		for _, ev := range sink.Events() {
			if len(ev.RawPayload) > remoteRunMaxRawPayloadBytes {
				t.Fatalf("event %s RawPayload len=%d exceeds cap %d", ev.Type, len(ev.RawPayload), remoteRunMaxRawPayloadBytes)
			}
			if len(ev.RawPayload) > 0 && !json.Valid(ev.RawPayload) {
				t.Fatalf("event %s RawPayload is not valid JSON: %s", ev.Type, string(ev.RawPayload))
			}
			switch ev.Type {
			case "native.malformed":
				malformedSeen++
				rawStr, _ := ev.Payload["raw"].(string)
				if len(rawStr) > remoteRunMaxMalformedRawBytes {
					t.Fatalf("native.malformed raw len=%d exceeds cap %d", len(rawStr), remoteRunMaxMalformedRawBytes)
				}
			case "llm.response":
				txt, _ := ev.Payload["text"].(string)
				if len(txt) > remoteRunMaxEventTextBytes {
					t.Fatalf("llm.response text len=%d exceeds cap %d", len(txt), remoteRunMaxEventTextBytes)
				}
			case "tool.result":
				content, _ := ev.Payload["content"].(string)
				if len(content) > remoteRunMaxEventTextBytes {
					t.Fatalf("tool.result content len=%d exceeds cap %d", len(content), remoteRunMaxEventTextBytes)
				}
			}
		}
		if malformedSeen != remoteRunMaxMalformedEvents {
			t.Fatalf("expected malformed event emissions capped at %d, got %d", remoteRunMaxMalformedEvents, malformedSeen)
		}
	})
}

func runBoundedPeakStream(t *testing.T, lineFn func(sid string, i int) string, n int, sink adapter.EventSink) (adapter.TaskOutcome, error, uint64, uint64) {
	t.Helper()
	adp := newRemoteTestAdapter(t)
	ctx := context.Background()
	tr := &fakeHarnessTransport{onRun: func(_ context.Context, spec adapter.ProcessSpec, p *fakeTransportProc) {
		<-p.stdinCh
		sid := sessionIDFromSpecArgv(spec.Argv)
		for i := 0; i < n; i++ {
			if _, err := io.WriteString(p.stdoutW, lineFn(sid, i)+"\n"); err != nil {
				break
			}
		}
		p.finish(0)
	}}
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agt_stream_bound", WorkDir: ".", WakeMode: adapter.WakeModeFresh,
		Policy: adapter.PolicyProfile{Model: "openai/gpt-5.4", PermissionMode: "bypassPermissions"}, Transport: tr,
	}); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	done := make(chan struct{})
	sd := make(chan struct{})
	var peak uint64
	go func() {
		defer close(sd)
		var ms runtime.MemStats
		for {
			select {
			case <-done:
				return
			default:
			}
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peak {
				peak = ms.HeapInuse
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	out, runErr := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_stream_bound", TaskID: "t", Prompt: "x"}, sink)
	close(done)
	<-sd
	return out, runErr, base.HeapInuse, peak
}

// Unique attacker-chosen 4 MiB tool part IDs must never be retained as keys in
// turn.emittedToolCall / emittedToolRes.
func TestRemoteRunToolCallIDMapGrowthBounded(t *testing.T) {
	pad := strings.Repeat("C", 4<<20)
	out, _, base, peak := runBoundedPeakStream(t, func(sid string, i int) string {
		return `{"type":"tool_use","sessionID":"` + sid + `","part":{"id":"` + strings.Repeat("x", 1) + string(rune('a'+(i%26))) + pad + `","tool":"x","state":{"status":"completed","output":"o"}}}`
	}, 128, nil)
	t.Logf("status=%s base=%dMiB peak=%dMiB", out.Status, base>>20, peak>>20)
	if peak > base+(256<<20) {
		t.Fatalf("tool callID maps grew heap excessively: base=%dMiB peak=%dMiB", base>>20, peak>>20)
	}
}

// Unique attacker-chosen 4 MiB step_finish IDs must never be retained as keys in
// turn.usage.stepCosts / stepTokens.
func TestRemoteRunStepIDMapGrowthBounded(t *testing.T) {
	pad := strings.Repeat("S", 4<<20)
	out, _, base, peak := runBoundedPeakStream(t, func(sid string, i int) string {
		return `{"type":"step_finish","sessionID":"` + sid + `","part":{"id":"` + string(rune('a'+(i%26))) + pad + `","cost":0.001,"tokens":{"input":1,"output":1}}}`
	}, 128, nil)
	t.Logf("status=%s base=%dMiB peak=%dMiB", out.Status, base>>20, peak>>20)
	if peak > base+(256<<20) {
		t.Fatalf("step ID maps grew heap excessively: base=%dMiB peak=%dMiB", base>>20, peak>>20)
	}
}

type maxIDFieldSink struct {
	mu       sync.Mutex
	maxField int
}

func (s *maxIDFieldSink) EmitEvent(ev adapter.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{"tool_use_id", "tool_name", "message_id", "step_id"} {
		if v, ok := ev.Payload[k].(string); ok && len(v) > s.maxField {
			s.maxField = len(v)
		}
	}
}
func (s *maxIDFieldSink) EmitUsage(adapter.UsageRecord) {}

// Event payload ID fields (tool_use_id, tool_name, message_id, step_id) must be capped at 256 bytes.
func TestRemoteRunEventIDFieldsBounded(t *testing.T) {
	pad := strings.Repeat("I", 8<<20)
	sink := &maxIDFieldSink{}
	_, _, _, _ = runBoundedPeakStream(t, func(sid string, i int) string {
		switch i {
		case 0:
			return `{"type":"tool_use","sessionID":"` + sid + `","part":{"id":"call_ok","tool":"` + pad + `","state":{"status":"completed","output":"o"}}}`
		default:
			return `{"type":"text","sessionID":"` + sid + `","part":{"id":"p1","messageID":"` + pad + `","type":"text","text":"hi"}}`
		}
	}, 2, sink)
	if sink.maxField > remoteRunMaxIDBytes {
		t.Fatalf("event id/name field len=%d exceeds max %d", sink.maxField, remoteRunMaxIDBytes)
	}
}

// Error event message stored in turn.turnErr / TaskOutcome.Error must be capped at 16 KiB.
func TestRemoteRunErrorMessageBounded(t *testing.T) {
	pad := strings.Repeat("E", 8<<20)
	out, _, _, _ := runBoundedPeakStream(t, func(sid string, _ int) string {
		return `{"type":"error","sessionID":"` + sid + `","error":{"message":"` + pad + `"}}`
	}, 1, nil)
	if len(out.Error) > remoteRunMaxErrorBytes {
		t.Fatalf("TaskOutcome.Error len=%d exceeds max %d", len(out.Error), remoteRunMaxErrorBytes)
	}
	if !strings.Contains(out.Error, "truncated") {
		t.Fatalf("expected truncation marker in TaskOutcome.Error, got len=%d", len(out.Error))
	}
}

// Distinct tool-call and step IDs per turn are capped at 4096; exceeding the cap fails the turn.
func TestRemoteRunDistinctIDMapCapsFailTurn(t *testing.T) {
	t.Run("tool_call_id_cap", func(t *testing.T) {
		out, err, _, _ := runBoundedPeakStream(t, func(sid string, i int) string {
			return `{"type":"tool_use","sessionID":"` + sid + `","part":{"id":"call_` + strings.Repeat("0", 1) + string(rune('a'+(i/676)%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+i%26)) + `","tool":"read","state":{"status":"completed","output":"ok"}}}`
		}, remoteRunMaxDistinctIDs+10, nil)
		if err == nil || out.Status != adapter.TaskFailed || !strings.Contains(out.Error, "exceeded max distinct tool call IDs") {
			t.Fatalf("expected tool call ID cap failure, got status=%s err=%v out.Error=%q", out.Status, err, out.Error)
		}
	})

	t.Run("step_id_cap", func(t *testing.T) {
		out, err, _, _ := runBoundedPeakStream(t, func(sid string, i int) string {
			return `{"type":"step_finish","sessionID":"` + sid + `","part":{"id":"step_` + string(rune('a'+(i/676)%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+i%26)) + `","cost":0.0001,"tokens":{"input":1,"output":1}}}`
		}, remoteRunMaxDistinctIDs+10, nil)
		if err == nil || out.Status != adapter.TaskFailed || !strings.Contains(out.Error, "exceeded max distinct step IDs") {
			t.Fatalf("expected step ID cap failure, got status=%s err=%v out.Error=%q", out.Status, err, out.Error)
		}
	})
}

// Spawning subagents (task/subagent/agent tool) flags CostUntracked=true because subagent
// model cost is not visible in the parent opencode run JSON stream.
func TestRemoteRunSubagentSpawnFlagsCostUntracked(t *testing.T) {
	adp := newRemoteTestAdapter(t)
	ctx := context.Background()
	tr := &fakeHarnessTransport{onRun: func(_ context.Context, spec adapter.ProcessSpec, p *fakeTransportProc) {
		<-p.stdinCh
		sid := sessionIDFromSpecArgv(spec.Argv)
		_, _ = io.WriteString(p.stdoutW, `{"type":"step_start","sessionID":"`+sid+`","part":{"id":"s1","type":"step-start"}}`+"\n")
		_, _ = io.WriteString(p.stdoutW, `{"type":"tool_use","sessionID":"`+sid+`","part":{"id":"call_sub","tool":"task","state":{"status":"completed","input":{"prompt":"child"},"output":"done"}}}`+"\n")
		_, _ = io.WriteString(p.stdoutW, `{"type":"step_finish","sessionID":"`+sid+`","part":{"id":"sf1","type":"step-finish","cost":0.005,"tokens":{"input":100,"output":25}}}`+"\n")
		_, _ = io.WriteString(p.stdoutW, `{"type":"text","sessionID":"`+sid+`","part":{"id":"t1","messageID":"m1","type":"text","text":"DONE"}}`+"\n")
		p.finish(0)
	}}
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agt_sub", WorkDir: ".", WakeMode: adapter.WakeModeFresh,
		Policy: adapter.PolicyProfile{Model: "openai/gpt-5.4", PermissionMode: "bypassPermissions"}, Transport: tr,
	}); err != nil {
		t.Fatal(err)
	}
	out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt_sub", TaskID: "t1", Prompt: "delegate"}, nil)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask: status=%s err=%v", out.Status, err)
	}
	if out.UsageDelta.CostUSD < 0.0049 || out.UsageDelta.CostUSD > 0.0051 {
		t.Fatalf("expected parent step cost $0.005 preserved, got %f", out.UsageDelta.CostUSD)
	}
	if !out.UsageDelta.CostUntracked || !strings.Contains(out.UsageDelta.CostUntrackedReason, "subagent") {
		t.Fatalf("expected CostUntracked=true with subagent reason, got %+v", out.UsageDelta)
	}
}
