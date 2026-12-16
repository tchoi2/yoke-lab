package claudecode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

var (
	fakeClaudeOnce sync.Once
	fakeClaudeBin  string
	fakeClaudeErr  error
)

func buildFakeClaude(t *testing.T) string {
	t.Helper()
	fakeClaudeOnce.Do(func() {
		dir, err := os.MkdirTemp("", "yoke-fake-claude-*")
		if err != nil {
			fakeClaudeErr = err
			return
		}
		bin := filepath.Join(dir, "fake-claude")
		// Locate repo root relative to this package (internal/adapter/claudecode -> ../../..).
		cmd := exec.Command("go", "build", "-o", bin, "../../../scripts/fake-claude")
		out, err := cmd.CombinedOutput()
		if err != nil {
			fakeClaudeErr = errors.New("build fake-claude: " + err.Error() + ": " + string(out))
			return
		}
		fakeClaudeBin = bin
	})
	if fakeClaudeErr != nil {
		t.Fatalf("%v", fakeClaudeErr)
	}
	return fakeClaudeBin
}

type testEnv struct {
	t        *testing.T
	dir      string
	stateDir string
	ds       *store.DaemonStore
	adp      *Adapter
}

func newTestEnv(t *testing.T, customize func(*Config)) *testEnv {
	t.Helper()
	bin := buildFakeClaude(t)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "fake-state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	cfg := Config{
		Binary:                 bin,
		Store:                  ds,
		LeaseTTL:               5 * time.Second,
		InterruptEscalateAfter: 300 * time.Millisecond,
		SleepTimeout:           3 * time.Second,
	}
	if customize != nil {
		customize(&cfg)
	}
	adp, err := New(cfg)
	if err != nil {
		t.Fatalf("New adapter: %v", err)
	}
	return &testEnv{t: t, dir: dir, stateDir: stateDir, ds: ds, adp: adp}
}

func (e *testEnv) policy() adapter.PolicyProfile {
	return adapter.PolicyProfile{
		Model:          "claude-haiku-4-5",
		PermissionMode: "manual",
		Trimmed:        true,
		Env: map[string]string{
			"FAKE_CLAUDE_STATE_DIR": e.stateDir,
		},
	}
}

type recordedInvocation struct {
	Args                 []string `json:"args"`
	PrintMode            bool     `json:"print_mode"`
	DisableSlashCommands bool     `json:"disable_slash_commands"`
	SessionID            string   `json:"session_id"`
	ResumeID             string   `json:"resume_id"`
	ForkSession          bool     `json:"fork_session"`
	TMUX                 string   `json:"tmux"`
	TMUXPane             string   `json:"tmux_pane"`
	ClaudeCode           string   `json:"claudecode"`
}

func (e *testEnv) readInvocations() []recordedInvocation {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.stateDir, "invocations.jsonl"))
	if err != nil {
		e.t.Fatalf("read invocations: %v", err)
	}
	var out []recordedInvocation
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var rec recordedInvocation
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			e.t.Fatalf("parse invocation %q: %v", ln, err)
		}
		out = append(out, rec)
	}
	return out
}

type collectingSink struct {
	mu     sync.Mutex
	events []adapter.Event
	usages []adapter.UsageRecord
	onEv   func(adapter.Event)
}

func (c *collectingSink) EmitEvent(ev adapter.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	fn := c.onEv
	c.mu.Unlock()
	if fn != nil {
		fn(ev)
	}
}

func (c *collectingSink) EmitUsage(u adapter.UsageRecord) {
	c.mu.Lock()
	c.usages = append(c.usages, u)
	c.mu.Unlock()
}

func (c *collectingSink) snapshot() ([]adapter.Event, []adapter.UsageRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.events), slices.Clone(c.usages)
}

func TestDescriptorPureData(t *testing.T) {
	d := Descriptor()
	if d.HarnessID != "claude-code" || d.LoopLocation != adapter.LoopLocationWorkspace || d.InstructionFile != "CLAUDE.md" {
		t.Fatalf("unexpected descriptor basics: %+v", d)
	}
	if !d.Capabilities.Steer || !d.Capabilities.Interrupt || !d.Capabilities.PTYAttach || !d.Capabilities.Fork || !d.Capabilities.NativeResume || !d.Capabilities.PermissionSTDIO {
		t.Fatalf("expected all 6 capabilities true: %+v", d.Capabilities)
	}
	if d.Slots["compact_at"] != adapter.SlotMeasured ||
		d.Slots["output_cap"] != adapter.SlotExtension ||
		d.Slots["report_cap"] != adapter.SlotExtension ||
		d.Slots["tool_allowlist"] != adapter.SlotNative ||
		d.Slots["model_override"] != adapter.SlotNative ||
		d.Slots["workspace_policy"] != adapter.SlotMeasured {
		t.Fatalf("unexpected slots: %+v", d.Slots)
	}
}

func TestColdWarmSleepResumeDeltaCostResetAndEnvHygiene(t *testing.T) {
	// Pollute parent env to verify D6.5 stripping of TMUX, TMUX_PANE, CLAUDECODE.
	t.Setenv("TMUX", "/tmp/tmux-1000/default,123,0")
	t.Setenv("TMUX_PANE", "%999")
	t.Setenv("CLAUDECODE", "1")

	env := newTestEnv(t, nil)
	ctx := context.Background()
	sid := uuid.NewString()

	// Cold start.
	resp1, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-1",
		SessionID:       "ses-1",
		NativeSessionID: sid,
		Title:           "worker-1",
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake cold: %v", err)
	}
	if resp1.Resumed || resp1.NativeSessionID != sid || resp1.PID <= 0 {
		t.Fatalf("unexpected cold resp: %+v", resp1)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 1 || pids[0] != resp1.PID {
		t.Fatalf("OwnedPIDs=%v, want [%d]", pids, resp1.PID)
	}

	// Turn 1 (cold): cost = $0.001200 -> delta = $0.001200.
	sink1 := &collectingSink{}
	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-1",
		TaskID:  "tsk-1",
		Prompt:  "REMEMBER:ORION-7",
	}, sink1)
	if err != nil {
		t.Fatalf("RunTask 1: %v", err)
	}
	if out1.Status != adapter.TaskCompleted || !strings.Contains(out1.Report, "STORED:ORION-7") {
		t.Fatalf("unexpected outcome 1: %+v", out1)
	}
	if math.Abs(out1.UsageDelta.CostUSD-0.001200) > 1e-9 {
		t.Fatalf("turn 1 delta=%.6f want 0.001200", out1.UsageDelta.CostUSD)
	}

	// Turn 2 (warm, same process): cumulative $0.001800 -> delta = $0.000600!
	sink2 := &collectingSink{}
	out2, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-1",
		TaskID:  "tsk-2",
		Prompt:  "RECALL",
	}, sink2)
	if err != nil {
		t.Fatalf("RunTask 2: %v", err)
	}
	if out2.Status != adapter.TaskCompleted || !strings.Contains(out2.Report, "ORION-7") {
		t.Fatalf("unexpected outcome 2: %+v", out2)
	}
	if math.Abs(out2.UsageDelta.CostUSD-0.000600) > 1e-9 {
		t.Fatalf("turn 2 delta=%.6f want 0.000600 (no double count)", out2.UsageDelta.CostUSD)
	}

	// Sleep -> 0 PIDs & lease released!
	if err := env.adp.Sleep(ctx, "agent-1"); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("after Sleep OwnedPIDs=%v, want empty", pids)
	}
	if _, err := env.ds.GetSessionLease(sid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after Sleep lease err=%v, want ErrNotFound", err)
	}

	// Wake (--resume): turn 3 cumulative $0.002400 -> delta = $0.000600 (persisted watermark!).
	resp2, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-1",
		SessionID:       "ses-1",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake resume: %v", err)
	}
	if !resp2.Resumed {
		t.Fatalf("expected Resumed=true")
	}

	sink3 := &collectingSink{}
	out3, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-1",
		TaskID:  "tsk-3",
		Prompt:  "RECALL after sleep",
	}, sink3)
	if err != nil {
		t.Fatalf("RunTask 3: %v", err)
	}
	if !strings.Contains(out3.Report, "ORION-7") {
		t.Fatalf("resumed session lost memory: %+v", out3)
	}
	if math.Abs(out3.UsageDelta.CostUSD-0.000600) > 1e-9 {
		t.Fatalf("turn 3 post-resume delta=%.6f want 0.000600", out3.UsageDelta.CostUSD)
	}

	// Turn 4: COST_RESET -> fresh process reporting $0.000500 (< $0.002400 watermark) -> delta=$0.000500 AND emits cost.watermark_reset!
	sink4 := &collectingSink{}
	out4, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-1",
		TaskID:  "tsk-4",
		Prompt:  "COST_RESET check",
	}, sink4)
	if err != nil {
		t.Fatalf("RunTask 4 (cost reset): %v", err)
	}
	if math.Abs(out4.UsageDelta.CostUSD-0.000500) > 1e-9 {
		t.Fatalf("cost reset delta=%.6f want 0.000500 (NOT 0!)", out4.UsageDelta.CostUSD)
	}
	evs4, _ := sink4.snapshot()
	foundReset := false
	for _, ev := range evs4 {
		if ev.Layer == adapter.LayerHarness && ev.Type == "cost.watermark_reset" {
			foundReset = true
			if ev.Payload["prev_total_usd"] == nil || ev.Payload["cur_total_usd"] == nil {
				t.Fatalf("cost.watermark_reset missing prev/cur payload: %+v", ev.Payload)
			}
		}
	}
	if !foundReset {
		t.Fatalf("expected C6 harness event cost.watermark_reset, got %d events", len(evs4))
	}

	if err := env.adp.Sleep(ctx, "agent-1"); err != nil {
		t.Fatalf("final Sleep: %v", err)
	}

	// Verify launch flags & env hygiene from recorded invocations.
	invs := env.readInvocations()
	if len(invs) != 2 {
		t.Fatalf("expected 2 invocations (cold + resume), got %d", len(invs))
	}
	for i, inv := range invs {
		if !inv.PrintMode || !inv.DisableSlashCommands {
			t.Fatalf("inv[%d] expected headless trimmed flags: %+v", i, inv)
		}
		if slices.Contains(inv.Args, "--bare") {
			t.Fatalf("inv[%d] MUST NEVER pass --bare: %v", i, inv.Args)
		}
		if inv.TMUX != "" || inv.TMUXPane != "" || inv.ClaudeCode != "" {
			t.Fatalf("inv[%d] leaked env vars: TMUX=%q TMUX_PANE=%q CLAUDECODE=%q", i, inv.TMUX, inv.TMUXPane, inv.ClaudeCode)
		}
	}
	if invs[0].SessionID != sid || invs[0].ResumeID != "" {
		t.Fatalf("cold invocation should use --session-id, got %+v", invs[0])
	}
	if invs[1].ResumeID != sid {
		t.Fatalf("wake invocation should use --resume, got %+v", invs[1])
	}
}

func TestActiveTurnGuardAndMidTurnSteer(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-steer",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	defer func() { _ = env.adp.Sleep(ctx, "agent-steer") }()

	var followUpErr, parkErr, steerErr error
	var triggered sync.Once
	sink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				triggered.Do(func() {
					// While turn is active: follow_up and park MUST return ErrTurnActive!
					followUpErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer",
						Mode:    adapter.ModeFollowUp,
						Urgency: adapter.UrgencyImmediate,
						Body:    "queued follow up",
					})
					parkErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer",
						Mode:    adapter.ModePark,
						Urgency: adapter.UrgencyPassive,
						Body:    "parked note",
					})
					// Steer MUST inject mid-turn!
					steerErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer",
						Mode:    adapter.ModeSteer,
						Urgency: adapter.UrgencyImmediate,
						Body:    "CHANGE_COURSE_NOW",
					})
				})
			}
		},
	}

	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-steer",
		TaskID:  "tsk-steer",
		Prompt:  "STEER_WAIT run step 1 then step 2",
	}, sink)
	if err != nil {
		t.Fatalf("RunTask: %v", err)
	}
	if !errors.Is(followUpErr, adapter.ErrTurnActive) {
		t.Fatalf("follow_up err=%v, want ErrTurnActive", followUpErr)
	}
	if !errors.Is(parkErr, adapter.ErrTurnActive) {
		t.Fatalf("park err=%v, want ErrTurnActive", parkErr)
	}
	if steerErr != nil {
		t.Fatalf("steer err=%v, want nil", steerErr)
	}
	if out.Status != adapter.TaskCompleted || !strings.Contains(out.Report, "STEERED:CHANGE_COURSE_NOW") {
		t.Fatalf("unexpected steered outcome: %+v", out)
	}
}

func TestPermissionsAllowAndDeny(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-perm",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	defer func() { _ = env.adp.Sleep(ctx, "agent-perm") }()

	// Unknown permission request returns ErrPermissionNotFound.
	if err := env.adp.RespondPermission(ctx, adapter.PermissionDecision{
		AgentID:   "agent-perm",
		RequestID: "nonexistent",
		Behavior:  adapter.PermissionAllow,
	}); !errors.Is(err, adapter.ErrPermissionNotFound) {
		t.Fatalf("RespondPermission unknown err=%v, want ErrPermissionNotFound", err)
	}

	// Case 1: Allow.
	var blockedAllow bool
	sinkAllow := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
				blockedAllow = true
				reqID, _ := ev.Payload["request_id"].(string)
				if err := env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID:   "agent-perm",
					RequestID: reqID,
					Behavior:  adapter.PermissionAllow,
				}); err != nil {
					t.Errorf("RespondPermission allow: %v", err)
				}
			}
		},
	}
	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-perm",
		TaskID:  "tsk-perm-allow",
		Prompt:  "ASK_PERM allow me",
	}, sinkAllow)
	if err != nil {
		t.Fatalf("RunTask allow: %v", err)
	}
	if !blockedAllow || !strings.Contains(out1.Report, "PERM_APPROVED") {
		t.Fatalf("allow failed: blocked=%v out=%+v", blockedAllow, out1)
	}

	// Case 2: Deny.
	sinkDeny := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
				reqID, _ := ev.Payload["request_id"].(string)
				if err := env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID:   "agent-perm",
					RequestID: reqID,
					Behavior:  adapter.PermissionDeny,
					Reason:    "policy blocked",
				}); err != nil {
					t.Errorf("RespondPermission deny: %v", err)
				}
			}
		},
	}
	out2, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-perm",
		TaskID:  "tsk-perm-deny",
		Prompt:  "ASK_PERM deny me",
	}, sinkDeny)
	if err != nil {
		t.Fatalf("RunTask deny: %v", err)
	}
	if !strings.Contains(out2.Report, "PERM_DENIED: policy blocked") {
		t.Fatalf("deny unexpected outcome: %+v", out2)
	}
}

func TestInterruptFencingCancelTaskAndSIGINTEscalation(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.InterruptEscalateAfter = 150 * time.Millisecond
	})
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-int",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	defer func() { _ = env.adp.Sleep(ctx, "agent-int") }()

	// Turn 1: stale expectedTurn is a no-op, valid expectedTurn interrupts cleanly & keeps worker alive.
	var intOnce sync.Once
	sink1 := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				intOnce.Do(func() {
					go func() {
						// Stale expectedTurn=99 must be a no-op.
						_ = env.adp.Interrupt(ctx, "agent-int", 99)
						time.Sleep(30 * time.Millisecond)
						// Matching expectedTurn=1 triggers control_request interrupt.
						_ = env.adp.Interrupt(ctx, "agent-int", 1)
					}()
				})
			}
		},
	}
	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-int-1",
		Prompt:  "INTERRUPT_WAIT long task",
	}, sink1)
	if err != nil {
		t.Fatalf("RunTask interrupt: %v", err)
	}
	if out1.Status != adapter.TaskFailed || !strings.Contains(out1.Report, "Interrupted") {
		t.Fatalf("unexpected interrupt outcome: %+v", out1)
	}

	// Worker MUST still be alive for Turn 2 (CancelTask -> TaskCanceled).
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
		Prompt:  "INTERRUPT_WAIT cancelable task",
	}, sink2)
	if err != nil {
		t.Fatalf("RunTask cancel: %v", err)
	}
	if out2.Status != adapter.TaskCanceled {
		t.Fatalf("CancelTask status=%q, want canceled", out2.Status)
	}

	// Turn 3: Normal warm turn proves worker survived both Interrupt and CancelTask!
	out3, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-after",
		Prompt:  "still alive?",
	}, nil)
	if err != nil || out3.Status != adapter.TaskCompleted {
		t.Fatalf("post-interrupt warm turn failed: out=%+v err=%v", out3, err)
	}

	// Turn 4: HANG_INTERRUPT ignores control_request -> escalates to SIGINT after 150ms!
	var hangOnce sync.Once
	sink4 := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				hangOnce.Do(func() {
					go func() {
						_ = env.adp.Interrupt(ctx, "agent-int", 4)
					}()
				})
			}
		},
	}
	start := time.Now()
	out4, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-hang",
		Prompt:  "HANG_INTERRUPT",
	}, sink4)
	if err == nil || out4.Status != adapter.TaskFailed {
		t.Fatalf("expected SIGINT escalation exit failure, got out=%+v err=%v", out4, err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("SIGINT escalation took too long: %v", elapsed)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("after SIGINT exit OwnedPIDs=%v, want empty", pids)
	}
}

func TestCrashWhileActiveHugeLineUnknownEventAndReportCap(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	sid := uuid.NewString()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-edge",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// Huge line (128 KB) + Unknown native event preserved in RawPayload + Big report (5 KB -> capped 2048 B).
	sink := &collectingSink{}
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-edge",
		TaskID:  "tsk-big",
		Prompt:  "UNKNOWN_EVENT HUGE_LINE:131072 BIG_REPORT:5000",
	}, sink)
	if err != nil {
		t.Fatalf("RunTask big: %v", err)
	}
	if !out.ReportTruncated || len(out.Report) > adapter.DefaultReportCapBytes {
		t.Fatalf("report cap not enforced: truncated=%v len=%d", out.ReportTruncated, len(out.Report))
	}
	evs, _ := sink.snapshot()
	foundUnknown := false
	for _, ev := range evs {
		if ev.Type == "native.custom_native_telemetry" && strings.Contains(string(ev.RawPayload), `"opaque-value"`) {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Fatalf("expected unknown native event preserved in RawPayload")
	}

	// Crash while active: fails without auto-replay, cleans up goroutines & releases lease!
	crashOut, crashErr := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-edge",
		TaskID:  "tsk-crash",
		Prompt:  "CRASH_NOW",
	}, nil)
	if crashErr == nil || crashOut.Status != adapter.TaskFailed {
		t.Fatalf("expected crash failure, got out=%+v err=%v", crashOut, crashErr)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("after crash OwnedPIDs=%v, want empty", pids)
	}
	if _, err := env.ds.GetSessionLease(sid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after crash lease err=%v, want ErrNotFound", err)
	}
}

func TestAttachPTYHandoffContentionAndSlashCommands(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	sid := uuid.NewString()

	// Start headless worker first.
	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-pty",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	if len(env.adp.OwnedPIDs()) != 1 {
		t.Fatalf("expected 1 headless PID")
	}

	// Hook PTYRunner to verify:
	// 1. Headless worker is already stopped (0 headless PIDs).
	// 2. "pty" lease is held in store.
	// 3. Concurrent StartOrWake fails fast with store.ErrLeaseHeld.
	// 4. Interactive args omit -p and --disable-slash-commands.
	ptyStarted := make(chan struct{})
	var ptyCmdArgs []string
	var contendedErr error
	var sawMode string

	env.adp.cfg.PTYRunner = func(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
		ptyCmdArgs = slices.Clone(cmd.Args)
		// Headless worker must be gone BEFORE PTY launches!
		if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
			t.Errorf("headless worker still alive during AttachPTY: %v", pids)
		}
		l, lerr := env.ds.GetSessionLease(sid)
		if lerr == nil {
			sawMode = l.Mode
		}
		// Concurrent StartOrWake MUST fail fast with ErrLeaseHeld!
		_, contendedErr = env.adp.StartOrWake(pctx, adapter.StartOrWakeReq{
			AgentID:         "agent-pty",
			NativeSessionID: sid,
			WorkDir:         env.dir,
			WakeMode:        adapter.WakeModeResume,
			Policy:          env.policy(),
		})
		close(ptyStarted)
		var stdoutBuf bytes.Buffer
		cmd.Stdin = strings.NewReader("hello interactive\n/exit\n")
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &bytes.Buffer{}
		if err := cmd.Run(); err != nil {
			return err
		}
		if !strings.Contains(stdoutBuf.String(), "slash_disabled=false") {
			t.Errorf("interactive stdout=%q, want slash_disabled=false", stdoutBuf.String())
		}
		return nil
	}

	if err := env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-pty",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("AttachPTY: %v", err)
	}
	<-ptyStarted

	if sawMode != "pty" {
		t.Fatalf("lease mode during AttachPTY=%q, want pty", sawMode)
	}
	if !errors.Is(contendedErr, store.ErrLeaseHeld) {
		t.Fatalf("contended StartOrWake during AttachPTY err=%v, want ErrLeaseHeld", contendedErr)
	}
	if slices.Contains(ptyCmdArgs, "--disable-slash-commands") || slices.Contains(ptyCmdArgs, "-p") {
		t.Fatalf("interactive PTY args must omit -p and --disable-slash-commands: %v", ptyCmdArgs)
	}
	if !slices.Contains(ptyCmdArgs, "--resume") || !slices.Contains(ptyCmdArgs, sid) {
		t.Fatalf("interactive PTY args missing --resume %s: %v", sid, ptyCmdArgs)
	}

	// Lease MUST be released after AttachPTY exits -> headless wake succeeds cleanly!
	if _, err := env.ds.GetSessionLease(sid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after AttachPTY lease err=%v, want ErrNotFound", err)
	}
	respAfter, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-pty",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake after AttachPTY: %v", err)
	}
	if respAfter.PID == resp.PID {
		t.Fatalf("expected fresh process PID after PTY handoff")
	}
	_ = env.adp.Sleep(ctx, "agent-pty")
}

func TestForkHonorsDeterministicUUIDWithoutMutatingSource(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	srcID := uuid.NewString()
	dstID := uuid.NewString()

	// Seed source session with ORION-7.
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-src",
		NativeSessionID: srcID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake src: %v", err)
	}
	if _, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-src",
		TaskID:  "tsk-seed",
		Prompt:  "REMEMBER:ORION-7",
	}, nil); err != nil {
		t.Fatalf("seed turn: %v", err)
	}
	if err := env.adp.Sleep(ctx, "agent-src"); err != nil {
		t.Fatalf("Sleep src: %v", err)
	}

	// Fork into deterministic dstID with a fork-only fact GAMMA-99.
	fResp, err := env.adp.Fork(ctx, adapter.ForkReq{
		SourceNativeID: srcID,
		TargetNativeID: dstID,
		WorkDir:        env.dir,
		Policy:         env.policy(),
		Prompt:         "REMEMBER:GAMMA-99",
	})
	if err != nil {
		t.Fatalf("Fork: %v", err)
	}
	if fResp.NativeSessionID != dstID {
		t.Fatalf("Fork NativeSessionID=%q, want %q", fResp.NativeSessionID, dstID)
	}

	// Wake source -> MUST have ORION-7 and MUST NOT have GAMMA-99!
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-src",
		NativeSessionID: srcID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("wake src: %v", err)
	}
	srcOut, err := env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-src", TaskID: "t1", Prompt: "RECALL"}, nil)
	if err != nil {
		t.Fatalf("recall src: %v", err)
	}
	if !strings.Contains(srcOut.Report, "ORION-7") || strings.Contains(srcOut.Report, "GAMMA-99") {
		t.Fatalf("source session mutated or missing seed: %q", srcOut.Report)
	}
	_ = env.adp.Sleep(ctx, "agent-src")

	// Wake fork -> MUST have BOTH ORION-7 and GAMMA-99!
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-fork",
		NativeSessionID: dstID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("wake fork: %v", err)
	}
	forkOut, err := env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-fork", TaskID: "t2", Prompt: "RECALL"}, nil)
	if err != nil {
		t.Fatalf("recall fork: %v", err)
	}
	if !strings.Contains(forkOut.Report, "ORION-7") || !strings.Contains(forkOut.Report, "GAMMA-99") {
		t.Fatalf("fork session missing inherited or fork-only context: %q", forkOut.Report)
	}
	_ = env.adp.Sleep(ctx, "agent-fork")
}

func TestLeaseRenewerKeepsLeaseAliveAndStopsOnLeaseLoss(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.LeaseTTL = 150 * time.Millisecond
	})
	ctx := context.Background()
	sid := uuid.NewString()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-renew",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// Wait longer than initial TTL (250ms > 150ms): renewer must keep lease held against another holder!
	time.Sleep(250 * time.Millisecond)
	if _, err := env.ds.AcquireSessionLease(sid, "intruder", "pty", time.Second, time.Now().UTC()); !errors.Is(err, store.ErrLeaseHeld) {
		t.Fatalf("expected renewed lease to block intruder, got err=%v", err)
	}

	if err := env.adp.Sleep(ctx, "agent-renew"); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
}

func TestInterruptVsResultRaceDoesNotHangRunTask(t *testing.T) {
	// Use an InterruptEscalateAfter longer than each turn's timeout: this test exercises the
	// Interrupt vs result doneCh/finishedCh race (not SIGINT escalation, which is covered by
	// TestInterruptFencingCancelTaskAndSIGINTEscalation). Under heavy CPU contention, a short
	// escalation timer (e.g. 200ms) can legitimately fire SIGINT before fake-claude finishes
	// emitting a fast turn's result, causing fake-claude to exit 0 mid-turn.
	env := newTestEnv(t, func(cfg *Config) {
		cfg.InterruptEscalateAfter = 10 * time.Second
	})
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-race",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	defer func() { _ = env.adp.Sleep(ctx, "agent-race") }()

	// Warm up the freshly spawned fake-claude subprocess so cold-start latency does not
	// skew iteration 1 of the race loop under heavy host load.
	warmCtx, warmCancel := context.WithTimeout(ctx, 10*time.Second)
	_, err := env.adp.RunTask(warmCtx, adapter.RunTaskReq{
		AgentID: "agent-race",
		TaskID:  "tsk-race-warmup",
		Prompt:  "warm up",
	}, nil)
	warmCancel()
	if err != nil {
		t.Fatalf("warmup RunTask err=%v", err)
	}

	// Run multiple fast turns while racing Interrupt() right as assistant/result arrives.
	// If Interrupt steals from doneCh instead of observing a separate closed finishedCh,
	// RunTask will hang until the context timeout!
	for i := 1; i <= 15; i++ {
		turnCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var wg sync.WaitGroup
		var onEvMu sync.Mutex
		var onEvClosed bool
		wg.Add(1)
		turnNum := i + 1 // turn 1 was the warmup turn
		sink := &collectingSink{
			onEv: func(ev adapter.Event) {
				if ev.Type == "llm.response" {
					onEvMu.Lock()
					if !onEvClosed {
						wg.Add(1)
						go func() {
							defer wg.Done()
							_ = env.adp.Interrupt(turnCtx, "agent-race", turnNum)
						}()
					}
					onEvMu.Unlock()
				}
			},
		}
		go func() {
			defer wg.Done()
			_ = env.adp.Interrupt(turnCtx, "agent-race", turnNum)
		}()
		_, err := env.adp.RunTask(turnCtx, adapter.RunTaskReq{
			AgentID: "agent-race",
			TaskID:  "tsk-race",
			Prompt:  "fast turn",
		}, sink)
		onEvMu.Lock()
		onEvClosed = true
		onEvMu.Unlock()
		wg.Wait()
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("iteration %d: RunTask hung (Interrupt raced with result and stole doneCh)", i)
		}
		if err != nil {
			t.Fatalf("iteration %d: unexpected RunTask err=%v", i, err)
		}
	}
}

func TestCrashDuringPendingPermissionCleansUpAndUnblocks(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	sid := uuid.NewString()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-crash-perm",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	reqIDCh := make(chan string, 1)
	sink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
				if id, _ := ev.Payload["request_id"].(string); id != "" {
					select {
					case reqIDCh <- id:
					default:
					}
				}
			}
		},
	}

	type resPair struct {
		out adapter.TaskOutcome
		err error
	}
	resCh := make(chan resPair, 1)
	go func() {
		o, e := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agent-crash-perm",
			TaskID:  "tsk-perm-crash",
			Prompt:  "ASK_PERM wait forever",
		}, sink)
		resCh <- resPair{o, e}
	}()

	var reqID string
	select {
	case reqID = <-reqIDCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for agent.blocked")
	}

	// Simulate sudden OOM / SIGKILL while permission prompt is pending!
	proc, err := os.FindProcess(resp.PID)
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	if err := proc.Kill(); err != nil {
		t.Fatalf("Kill worker: %v", err)
	}

	select {
	case r := <-resCh:
		if r.err == nil || r.out.Status != adapter.TaskFailed {
			t.Fatalf("expected failed outcome after crash during permission, got out=%+v err=%v", r.out, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("RunTask hung after worker crashed during pending permission")
	}

	// Responding to the stale permission after crash must return ErrNotAwake cleanly.
	if err := env.adp.RespondPermission(ctx, adapter.PermissionDecision{
		AgentID:   "agent-crash-perm",
		RequestID: reqID,
		Behavior:  adapter.PermissionAllow,
	}); !errors.Is(err, adapter.ErrNotAwake) {
		t.Fatalf("RespondPermission after crash err=%v, want ErrNotAwake", err)
	}

	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("OwnedPIDs after crash=%v, want empty", pids)
	}
	if _, err := env.ds.GetSessionLease(sid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("lease after crash err=%v, want ErrNotFound", err)
	}
}

func TestConcurrentAttachPTYAndSleepRaceFree(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	sid := uuid.NewString()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-pty-race",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	var sleepErr, ptyErr error
	go func() {
		defer wg.Done()
		sleepErr = env.adp.Sleep(ctx, "agent-pty-race")
	}()
	go func() {
		defer wg.Done()
		ptyErr = env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
			AgentID:         "agent-pty-race",
			NativeSessionID: sid,
			WorkDir:         env.dir,
			Policy:          env.policy(),
			Stdin:           strings.NewReader("/exit\n"),
			Stdout:          &bytes.Buffer{},
			Stderr:          &bytes.Buffer{},
		})
	}()
	wg.Wait()

	if sleepErr != nil {
		t.Fatalf("concurrent Sleep err=%v", sleepErr)
	}
	if ptyErr != nil {
		t.Fatalf("concurrent AttachPTY err=%v", ptyErr)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("leaked PIDs after concurrent Sleep+AttachPTY: %v", pids)
	}
	if _, err := env.ds.GetSessionLease(sid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("leaked lease after concurrent Sleep+AttachPTY: err=%v", err)
	}
}

func TestInterruptDoesNotStealResultFromDoneCh(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.InterruptEscalateAfter = 2 * time.Second
	})
	ctx := context.Background()

	// Create a synthetic awake worker with a dummy pipe so we can deterministically
	// race Interrupt() waiting on turn completion against handleResult() without RunTask dequeuing first.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()
	defer pw.Close()

	doneCh := make(chan turnDone, 1)
	turn := &activeTurn{
		taskID:     "tsk-steal",
		sessionID:  "ses-steal",
		turnSeq:    1,
		doneCh:     doneCh,
		finishedCh: make(chan struct{}),
	}
	w := &worker{
		adapter:          env.adp,
		agentID:          "agent-steal",
		sessionID:        "ses-steal",
		sessionKey:       "ses-steal",
		nativeSessionID:  "ses-steal",
		stdin:            pw,
		turnActive:       true,
		turnSeq:          1,
		currentTask:      turn,
		pendingPerms:     make(map[string]*pendingPerm),
		interruptWaiters: make(map[string]chan struct{}),
		exitedCh:         make(chan struct{}),
	}
	env.adp.mu.Lock()
	env.adp.workers["agent-steal"] = w
	env.adp.mu.Unlock()
	defer env.adp.removeWorker(w)

	intDone := make(chan error, 1)
	go func() {
		intDone <- env.adp.Interrupt(ctx, "agent-steal", 1)
	}()

	// Wait until Interrupt has written control_request and registered its waiter.
	buf := make([]byte, 4096)
	if _, err := pr.Read(buf); err != nil {
		t.Fatalf("read interrupt frame: %v", err)
	}
	time.Sleep(20 * time.Millisecond)

	// Now simulate result arriving BEFORE RunTask dequeues doneCh!
	resJSON := []byte(`{"type":"result","subtype":"success","is_error":false,"result":"done","session_id":"ses-steal","total_cost_usd":0.001}`)
	wf, err := DecodeWireFrame(resJSON)
	if err != nil {
		t.Fatalf("DecodeWireFrame: %v", err)
	}
	w.handleResult(wf)

	select {
	case ierr := <-intDone:
		if ierr != nil {
			t.Fatalf("Interrupt returned error: %v", ierr)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("Interrupt did not wake when result arrived")
	}

	// RunTask MUST still be able to receive its turnDone from doneCh!
	select {
	case td := <-doneCh:
		if td.outcome.Status != adapter.TaskCompleted {
			t.Fatalf("unexpected outcome: %+v", td.outcome)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatalf("BUG: Interrupt stole turnDone from RunTask's doneCh!")
	}
}

type signalSpyProc struct {
	stdin   io.WriteCloser
	signals atomic.Int32
}

func (s *signalSpyProc) PID() int              { return 0 }
func (s *signalSpyProc) Stdin() io.WriteCloser { return s.stdin }
func (s *signalSpyProc) Stdout() io.ReadCloser { return nil }
func (s *signalSpyProc) Stderr() io.ReadCloser { return nil }
func (s *signalSpyProc) Signal(string) error   { s.signals.Add(1); return nil }
func (s *signalSpyProc) Kill() error           { s.signals.Add(1); return nil }
func (s *signalSpyProc) Wait() (int, error)    { return 0, nil }
func (s *signalSpyProc) Close() error          { return nil }

func TestInterruptTimerExpiryDoesNotSignalFinishedTurn(t *testing.T) {
	// With a 1ns escalation timer and an already-finished turn, both turnFinishedCh
	// and timer.C are ready simultaneously in Interrupt's select. Without the re-check
	// guard in case <-timer.C, Go's pseudo-random select picks timer.C ~50% of the time
	// and sends a stray SIGINT to the worker.
	env := newTestEnv(t, func(cfg *Config) {
		cfg.InterruptEscalateAfter = time.Nanosecond
	})
	ctx := context.Background()

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()
	defer pw.Close()
	go func() {
		_, _ = io.Copy(io.Discard, pr)
	}()

	spy := &signalSpyProc{stdin: pw}
	for i := 0; i < 100; i++ {
		finishedCh := make(chan struct{})
		close(finishedCh)
		turn := &activeTurn{
			taskID:     "tsk-finished",
			sessionID:  "ses-finished",
			turnSeq:    1,
			doneCh:     make(chan turnDone, 1),
			finishedCh: finishedCh,
		}
		w := &worker{
			adapter:          env.adp,
			agentID:          "agent-timer-guard",
			sessionID:        "ses-finished",
			sessionKey:       "ses-finished",
			nativeSessionID:  "ses-finished",
			proc:             spy,
			stdin:            pw,
			turnActive:       true,
			turnSeq:          1,
			currentTask:      turn,
			pendingPerms:     make(map[string]*pendingPerm),
			interruptWaiters: make(map[string]chan struct{}),
			exitedCh:         make(chan struct{}),
		}
		env.adp.mu.Lock()
		env.adp.workers["agent-timer-guard"] = w
		env.adp.mu.Unlock()

		if err := env.adp.Interrupt(ctx, "agent-timer-guard", 1); err != nil {
			t.Fatalf("iter %d: Interrupt err=%v", i, err)
		}
		env.adp.removeWorker(w)
	}
	if got := spy.signals.Load(); got != 0 {
		t.Fatalf("expected 0 stray signals on already-finished turn, got %d", got)
	}
}

// writeTestExecScript writes an executable test script via a temporary file in
// the target directory (write -> close -> chmod -> rename) so concurrent
// readers and executors never observe a half-written or truncated script.
// Transient Linux ETXTBSY errors (when a concurrent fork inherits the temporary
// write fd before execve completes) are resolved on the exec side by
// sandboxdriver.RetryStartOnETXTBSY.
func writeTestExecScript(t *testing.T, path, body string, perm os.FileMode) {
	t.Helper()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-exec-*")
	if err != nil {
		t.Fatalf("create temp script %s: %v", path, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		t.Fatalf("write temp script %s: %v", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		t.Fatalf("close temp script %s: %v", path, err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		t.Fatalf("chmod temp script %s: %v", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		t.Fatalf("rename temp script %s: %v", path, err)
	}
}

func TestStartOrWakeDoesNotReturnDyingWorkerInTeardown(t *testing.T) {
	// Spawn a real helper script that closes stdout immediately (so runReader exits its
	// read loop and marks w.closed = true) while staying alive until releaseFile is
	// created (so runReader stays deterministically blocked in proc.Wait() regardless
	// of host load).
	env := newTestEnv(t, nil)
	ctx := context.Background()
	sid := uuid.NewString()

	releaseFile := filepath.Join(env.dir, "release-dying-worker")
	t.Cleanup(func() {
		_ = os.WriteFile(releaseFile, []byte("go"), 0o600)
	})

	dyingScript := filepath.Join(env.dir, "dying-worker.sh")
	scriptBody := fmt.Sprintf("#!/bin/sh\nexec 1>&-\nwhile [ ! -f %q ]; do sleep 0.01; done\nexit 0\n", releaseFile)
	writeTestExecScript(t, dyingScript, scriptBody, 0o700)

	// Start the dying worker using the custom script.
	realBin := env.adp.cfg.Binary
	env.adp.cfg.Binary = dyingScript
	resp1, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-dying",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake dying: %v", err)
	}

	// Wait deterministically until runReader has observed stdout EOF and marked
	// w.closed = true (now blocked in proc.Wait() waiting on releaseFile).
	deadline := time.Now().Add(5 * time.Second)
	enteredTeardown := false
	for time.Now().Before(deadline) {
		w := env.adp.getWorker("agent-dying")
		if w == nil {
			t.Fatalf("dying worker disappeared before releaseFile was created")
		}
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if closed {
			select {
			case <-w.exitedCh:
				t.Fatalf("dying worker exited before releaseFile was created")
			default:
			}
			enteredTeardown = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !enteredTeardown {
		t.Fatalf("dying worker never entered teardown (w.closed=false after 5s)")
	}

	// Switch back to fake-claude for the replacement worker.
	env.adp.cfg.Binary = realBin

	// First verify ctx cancellation is respected if caller times out waiting for dying worker teardown.
	shortCtx, shortCancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer shortCancel()
	if _, err := env.adp.StartOrWake(shortCtx, adapter.StartOrWakeReq{
		AgentID:         "agent-dying",
		NativeSessionID: sid,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("StartOrWake with short ctx during teardown: err=%v, want context.DeadlineExceeded (must not return dying worker)", err)
	}

	// Start replacement StartOrWake while dying worker is still in teardown, then
	// release the dying script so teardown completes and StartOrWake spawns a FRESH worker.
	type wakeRes struct {
		resp adapter.StartOrWakeResp
		err  error
	}
	resCh := make(chan wakeRes, 1)
	go func() {
		r, werr := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:         "agent-dying",
			NativeSessionID: sid,
			WorkDir:         env.dir,
			WakeMode:        adapter.WakeModeResume,
			Policy:          env.policy(),
		})
		resCh <- wakeRes{resp: r, err: werr}
	}()

	// Release the dying worker so proc.Wait() finishes and StartOrWake proceeds.
	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write releaseFile: %v", err)
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("StartOrWake replacement: %v", res.err)
	}
	resp2 := res.resp
	if resp2.PID == resp1.PID {
		t.Fatalf("StartOrWake returned dying PID %d instead of spawning fresh worker", resp1.PID)
	}
	defer func() { _ = env.adp.Sleep(ctx, "agent-dying") }()

	// Replacement worker must immediately accept RunTask cleanly.
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-dying",
		TaskID:  "tsk-after-dying",
		Prompt:  "alive check",
	}, nil)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask on replacement worker failed: out=%+v err=%v", out, err)
	}
}

func TestRespondPermissionInvalidBehaviorPreservesPendingPermission(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-perm-retry",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	defer func() { _ = env.adp.Sleep(ctx, "agent-perm-retry") }()

	var invalidErr, retryErr error
	sink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
				reqID, _ := ev.Payload["request_id"].(string)
				// Invalid behavior must fail WITHOUT deleting pendingPerms[reqID].
				invalidErr = env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID:   "agent-perm-retry",
					RequestID: reqID,
					Behavior:  "bogus",
				})
				// Valid retry MUST still find the pending permission and unblock the turn!
				retryErr = env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID:   "agent-perm-retry",
					RequestID: reqID,
					Behavior:  adapter.PermissionAllow,
				})
			}
		},
	}

	turnCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := env.adp.RunTask(turnCtx, adapter.RunTaskReq{
		AgentID: "agent-perm-retry",
		TaskID:  "tsk-perm-retry",
		Prompt:  "ASK_PERM retry test",
	}, sink)
	if invalidErr == nil {
		t.Fatalf("expected error for invalid behavior")
	}
	if retryErr != nil {
		t.Fatalf("valid retry after invalid behavior failed: %v", retryErr)
	}
	if err != nil || out.Status != adapter.TaskCompleted || !strings.Contains(out.Report, "PERM_APPROVED") {
		t.Fatalf("turn did not complete after retry: out=%+v err=%v", out, err)
	}
}

func TestHandleResultKeepsTurnActiveUntilEventsEmitted(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-order",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	defer func() { _ = env.adp.Sleep(ctx, "agent-order") }()

	var deliverDuringUsageErr error
	var deliverDuringCompletedErr error
	var sawUsage, sawCompleted bool

	sink := adapter.CallbackSink{
		OnUsage: func(u adapter.UsageRecord) {
			sawUsage = true
			// Turn 1 is still finalizing: turnActive MUST still be true (ErrTurnActive)!
			deliverDuringUsageErr = env.adp.Deliver(ctx, adapter.DeliverReq{
				AgentID: "agent-order",
				Mode:    adapter.ModeFollowUp,
				Urgency: adapter.UrgencyImmediate,
				Body:    "too early during usage",
			})
		},
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "task.completed" {
				sawCompleted = true
				deliverDuringCompletedErr = env.adp.Deliver(ctx, adapter.DeliverReq{
					AgentID: "agent-order",
					Mode:    adapter.ModeFollowUp,
					Urgency: adapter.UrgencyImmediate,
					Body:    "too early during task.completed",
				})
			}
		},
	}

	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-order",
		TaskID:  "tsk-order-1",
		Prompt:  "hello order",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask: out=%+v err=%v", out, err)
	}
	if !sawUsage || !sawCompleted {
		t.Fatalf("expected both usage and task.completed callbacks: sawUsage=%v sawCompleted=%v", sawUsage, sawCompleted)
	}
	if !errors.Is(deliverDuringUsageErr, adapter.ErrTurnActive) {
		t.Fatalf("Deliver(follow_up) during EmitUsage err=%v, want ErrTurnActive", deliverDuringUsageErr)
	}
	if !errors.Is(deliverDuringCompletedErr, adapter.ErrTurnActive) {
		t.Fatalf("Deliver(follow_up) during task.completed err=%v, want ErrTurnActive", deliverDuringCompletedErr)
	}
}

func TestAttachPTYLostLeaseCancelsPTYAndProcessGroup(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.LeaseTTL = 120 * time.Millisecond
	})
	ctx := context.Background()
	sid := uuid.NewString()

	// Use a helper script that spawns a grandchild sleep process in the same process group
	// and writes the grandchild PID to a file, so we verify BOTH lease-loss cancel AND process-group kill!
	grandchildPIDFile := filepath.Join(env.dir, "grandchild.pid")
	ptyScript := filepath.Join(env.dir, "pty-group.sh")
	scriptBody := "#!/bin/sh\nsleep 30 &\necho $! > " + grandchildPIDFile + "\nwait\n"
	writeTestExecScript(t, ptyScript, scriptBody, 0o700)
	env.adp.cfg.Binary = ptyScript

	var gotHasCancel bool
	var gotWaitDelay time.Duration
	origRunner := env.adp.defaultPTYRunner
	env.adp.cfg.PTYRunner = func(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
		gotHasCancel = cmd.Cancel != nil
		gotWaitDelay = cmd.WaitDelay
		return origRunner(pctx, cmd, req)
	}

	ptyDone := make(chan error, 1)
	go func() {
		ptyDone <- env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
			AgentID:         "agent-pty-loss",
			NativeSessionID: sid,
			WorkDir:         env.dir,
			Policy:          env.policy(),
			Stdout:          &bytes.Buffer{},
			Stderr:          &bytes.Buffer{},
		})
	}()

	// Wait for PTY to acquire its lease and spawn the grandchild.
	var lease store.SessionLease
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		l, err := env.ds.GetSessionLease(sid)
		if err == nil && l.Mode == "pty" {
			if b, rerr := os.ReadFile(grandchildPIDFile); rerr == nil && strings.TrimSpace(string(b)) != "" {
				lease = l
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if lease.Mode != "pty" {
		t.Fatalf("PTY never acquired lease or spawned grandchild")
	}

	// Simulate lease loss: release PTY lease and let another holder acquire it.
	if err := env.ds.ReleaseSessionLease(sid, lease.HolderID, lease.FenceToken); err != nil {
		t.Fatalf("release PTY lease: %v", err)
	}
	if _, err := env.ds.AcquireSessionLease(sid, "replacement-holder", "headless", time.Minute, time.Now().UTC()); err != nil {
		t.Fatalf("acquire replacement lease: %v", err)
	}

	// PTY MUST be canceled promptly by renewer upon ErrLeaseLost!
	select {
	case <-ptyDone:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("AttachPTY did not cancel running PTY after store.ErrLeaseLost")
	}

	if !gotHasCancel || gotWaitDelay <= 0 {
		t.Fatalf("expected cmd.Cancel and cmd.WaitDelay configured on AttachPTY: hasCancel=%v waitDelay=%v", gotHasCancel, gotWaitDelay)
	}

	// Verify grandchild in the process group was ALSO terminated!
	b, _ := os.ReadFile(grandchildPIDFile)
	gcPID := strings.TrimSpace(string(b))
	if gcPID != "" {
		// Give kernel a brief moment to reap/remove /proc/<gcPID>.
		gcDead := false
		for i := 0; i < 30; i++ {
			if _, err := os.Stat("/proc/" + gcPID); err != nil {
				gcDead = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !gcDead {
			t.Fatalf("grandchild PID %s in PTY process group survived cancellation", gcPID)
		}
	}

	// Also verify Fork cancels its entire process group on ctx cancel.
	forkGrandchildFile := filepath.Join(env.dir, "fork-gc.pid")
	forkScript := filepath.Join(env.dir, "fork-group.sh")
	forkBody := "#!/bin/sh\nsleep 30 &\necho $! > " + forkGrandchildFile + "\nwait\n"
	writeTestExecScript(t, forkScript, forkBody, 0o700)
	env.adp.cfg.Binary = forkScript

	forkCtx, forkCancel := context.WithCancel(ctx)
	forkDone := make(chan error, 1)
	go func() {
		_, err := env.adp.Fork(forkCtx, adapter.ForkReq{
			SourceNativeID: sid,
			TargetNativeID: uuid.NewString(),
			WorkDir:        env.dir,
			Policy:         env.policy(),
		})
		forkDone <- err
	}()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, rerr := os.ReadFile(forkGrandchildFile); rerr == nil && strings.TrimSpace(string(b)) != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	forkCancel()
	select {
	case err := <-forkDone:
		if err == nil {
			t.Fatalf("expected Fork error on ctx cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Fork did not exit on ctx cancel")
	}
	fb, _ := os.ReadFile(forkGrandchildFile)
	forkGCPID := strings.TrimSpace(string(fb))
	if forkGCPID != "" {
		gcDead := false
		for i := 0; i < 30; i++ {
			if _, err := os.Stat("/proc/" + forkGCPID); err != nil {
				gcDead = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !gcDead {
			t.Fatalf("grandchild PID %s in Fork process group survived cancellation", forkGCPID)
		}
	}
}

func TestAttachPTYDoesNotStopUnrelatedSessionUnderSameAgentID(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	sidLive := uuid.NewString()
	sidOther := uuid.NewString()

	// Start a live headless worker for agent-shared on sidLive.
	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-shared",
		NativeSessionID: sidLive,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake sidLive: %v", err)
	}
	defer func() { _ = env.adp.Sleep(ctx, "agent-shared") }()

	// AttachPTY under the SAME agentID but targeting a DIFFERENT session sidOther.
	var pidsDuringPTY []int
	origRunner := env.adp.defaultPTYRunner
	env.adp.cfg.PTYRunner = func(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
		pidsDuringPTY = env.adp.OwnedPIDs()
		return origRunner(pctx, cmd, req)
	}

	if err := env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-shared",
		NativeSessionID: sidOther,
		WorkDir:         env.dir,
		Policy:          env.policy(),
		Stdin:           strings.NewReader("/exit\n"),
		Stdout:          &bytes.Buffer{},
		Stderr:          &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("AttachPTY sidOther: %v", err)
	}

	// Unrelated live worker for sidLive MUST NOT have been stopped!
	if !slices.Contains(pidsDuringPTY, resp.PID) {
		t.Fatalf("AttachPTY on sidOther stopped unrelated live worker PID %d (pidsDuringPTY=%v)", resp.PID, pidsDuringPTY)
	}
	if pidsAfter := env.adp.OwnedPIDs(); !slices.Contains(pidsAfter, resp.PID) {
		t.Fatalf("unrelated live worker PID %d missing after AttachPTY (pidsAfter=%v)", resp.PID, pidsAfter)
	}
	// Verify sidLive still responds cleanly!
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-shared",
		TaskID:  "tsk-still-alive",
		Prompt:  "still alive",
	}, nil)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("unrelated sidLive worker broken after AttachPTY on sidOther: out=%+v err=%v", out, err)
	}
}

func TestBuildHeadlessArgsAlwaysIsolatesSettingsAndMCP(t *testing.T) {
	for _, resume := range []bool{false, true} {
		args := buildHeadlessArgs(adapter.StartOrWakeReq{AgentID: "agt-flags"}, "ses-123", resume)
		joined := strings.Join(args, " ")
		if !slices.Contains(args, "--strict-mcp-config") {
			t.Fatalf("resume=%v: missing --strict-mcp-config in %v", resume, args)
		}
		if !slices.Contains(args, "--disable-slash-commands") {
			t.Fatalf("resume=%v: missing --disable-slash-commands in %v", resume, args)
		}
		idx := slices.Index(args, "--setting-sources")
		if idx < 0 || idx+1 >= len(args) || args[idx+1] != "" {
			t.Fatalf("resume=%v: expected --setting-sources \"\" in %q", resume, joined)
		}
		mcpIdx := slices.Index(args, "--mcp-config")
		if mcpIdx < 0 || mcpIdx+1 >= len(args) || args[mcpIdx+1] != defaultEmptyMCPConfig {
			t.Fatalf("resume=%v: expected default empty --mcp-config in %q", resume, joined)
		}
	}
}
