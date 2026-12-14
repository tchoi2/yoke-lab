package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/claudecode"
	"github.com/tchoi2/yoke/internal/store"
)

func must(err error, label string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL [%s]: %v\n", label, err)
		os.Exit(1)
	}
}

func assertNear(got, want float64, label string) {
	if math.Abs(got-want) > 1e-9 {
		fmt.Fprintf(os.Stderr, "FAIL [%s]: got %.6f, want %.6f\n", label, got, want)
		os.Exit(1)
	}
}

func procExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

func main() {
	fakeBin := flag.String("fake-claude", "", "path to fake-claude binary")
	workDir := flag.String("work-dir", "", "isolated workspace directory")
	dbPath := flag.String("db", "", "path to isolated daemon.db")
	stateDir := flag.String("state-dir", "", "path to fake-claude state dir")
	flag.Parse()

	if *fakeBin == "" || *workDir == "" || *dbPath == "" || *stateDir == "" {
		fmt.Fprintln(os.Stderr, "usage: demo-cc-adapter --fake-claude <bin> --work-dir <dir> --db <path> --state-dir <dir>")
		os.Exit(2)
	}

	ds, err := store.OpenDaemonStore(*dbPath)
	must(err, "open daemon store")
	defer func() { _ = ds.Close() }()

	reg := adapter.NewRegistry()
	adp, err := claudecode.New(claudecode.Config{
		Binary:                 *fakeBin,
		Store:                  ds,
		LeaseTTL:               10 * time.Second,
		InterruptEscalateAfter: 1 * time.Second,
		SleepTimeout:           5 * time.Second,
	})
	must(err, "new claudecode adapter")
	must(reg.Register(adp), "register claudecode adapter")

	desc, ok := reg.Descriptor(claudecode.HarnessID)
	if !ok {
		must(errors.New("descriptor missing"), "registry lookup")
	}
	fmt.Printf("== Registered HarnessDescriptor: id=%s loop=%s caps=%+v\n", desc.HarnessID, desc.LoopLocation, desc.Capabilities)

	ctx := context.Background()
	sid := uuid.NewString()
	policy := adapter.PolicyProfile{
		Model:          "claude-haiku-4-5",
		PermissionMode: "manual",
		Trimmed:        true,
		ReportCapBytes: 2048,
		Env: map[string]string{
			"FAKE_CLAUDE_STATE_DIR": *stateDir,
		},
	}

	// 1. Cold start
	fmt.Println("\n[1] Cold StartOrWake + Turn 1")
	start1, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "worker-demo",
		SessionID:       "ses-demo",
		NativeSessionID: sid,
		Title:           "m2-cc-demo",
		WorkDir:         *workDir,
		WakeMode:        adapter.WakeModeFresh,
		Policy:          policy,
	})
	must(err, "cold StartOrWake")
	fmt.Printf("    pid=%d native_session_id=%s lease_token=%d owned_pids=%v\n", start1.PID, start1.NativeSessionID, start1.LeaseToken, adp.OwnedPIDs())

	out1, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "worker-demo",
		TaskID:  "tsk-1",
		Prompt:  "REMEMBER:ORION-7",
	}, nil)
	must(err, "turn 1")
	assertNear(out1.UsageDelta.CostUSD, 0.001200, "turn 1 delta")
	fmt.Printf("    status=%s report=%q delta_usd=$%.6f\n", out1.Status, out1.Report, out1.UsageDelta.CostUSD)

	// 2. Warm turn on same live process
	fmt.Println("\n[2] Warm Turn 2 (same worker process, delta cost)")
	out2, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "worker-demo",
		TaskID:  "tsk-2",
		Prompt:  "RECALL",
	}, nil)
	must(err, "turn 2")
	assertNear(out2.UsageDelta.CostUSD, 0.000600, "turn 2 delta")
	if !strings.Contains(out2.Report, "ORION-7") {
		must(fmt.Errorf("missing ORION-7 in %q", out2.Report), "warm recall")
	}
	fmt.Printf("    status=%s report=%q delta_usd=$%.6f owned_pids=%v\n", out2.Status, out2.Report, out2.UsageDelta.CostUSD, adp.OwnedPIDs())

	// 3. Mid-turn steer + active-turn guard (follow_up / park rejected with ErrTurnActive)
	fmt.Println("\n[3] Mid-Turn Steer + Active-Turn Guard (D2.8)")
	var steerOnce sync.Once
	var fuErr, pkErr, stErr error
	sinkSteer := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				steerOnce.Do(func() {
					fuErr = adp.Deliver(ctx, adapter.DeliverReq{AgentID: "worker-demo", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "hold me"})
					pkErr = adp.Deliver(ctx, adapter.DeliverReq{AgentID: "worker-demo", Mode: adapter.ModePark, Urgency: adapter.UrgencyPassive, Body: "park me"})
					stErr = adp.Deliver(ctx, adapter.DeliverReq{AgentID: "worker-demo", Mode: adapter.ModeSteer, Urgency: adapter.UrgencyImmediate, Body: "SKIP_STEP2_NOW"})
				})
			}
		},
	}
	out3, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "worker-demo",
		TaskID:  "tsk-3",
		Prompt:  "STEER_WAIT run step 1 then step 2",
	}, sinkSteer)
	must(err, "steer turn")
	if !errors.Is(fuErr, adapter.ErrTurnActive) || !errors.Is(pkErr, adapter.ErrTurnActive) || stErr != nil {
		must(fmt.Errorf("guard failed: follow_up=%v park=%v steer=%v", fuErr, pkErr, stErr), "active-turn guard")
	}
	if !strings.Contains(out3.Report, "STEERED:SKIP_STEP2_NOW") {
		must(fmt.Errorf("expected steered reply, got %q", out3.Report), "steer reply")
	}
	fmt.Printf("    follow_up=%v park=%v steer=ok report=%q delta_usd=$%.6f\n", fuErr, pkErr, out3.Report, out3.UsageDelta.CostUSD)

	// 4. Permission block + approve
	fmt.Println("\n[4] Permission Block (can_use_tool) + RespondPermission(allow)")
	var sawBlocked, sawResumed bool
	sinkPerm := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
				sawBlocked = true
				reqID, _ := ev.Payload["request_id"].(string)
				fmt.Printf("    event=%s kind=%v request_id=%s tool=%v\n", ev.Type, ev.Payload["kind"], reqID, ev.Payload["tool_name"])
				must(adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID:   "worker-demo",
					RequestID: reqID,
					Behavior:  adapter.PermissionAllow,
				}), "RespondPermission allow")
			}
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.resumed" {
				sawResumed = true
			}
		},
	}
	out4, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "worker-demo",
		TaskID:  "tsk-4",
		Prompt:  "ASK_PERM run shell command",
	}, sinkPerm)
	must(err, "permission turn")
	if !sawBlocked || !sawResumed || !strings.Contains(out4.Report, "PERM_APPROVED") {
		must(fmt.Errorf("perm failed blocked=%v resumed=%v report=%q", sawBlocked, sawResumed, out4.Report), "permission flow")
	}
	fmt.Printf("    resumed=%v report=%q delta_usd=$%.6f\n", sawResumed, out4.Report, out4.UsageDelta.CostUSD)

	// 5. control_request interrupt (keeps worker alive!)
	fmt.Println("\n[5] Cooperative control_request Interrupt (worker stays alive)")
	var intOnce sync.Once
	sinkInt := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				intOnce.Do(func() {
					go func() {
						must(adp.Interrupt(ctx, "worker-demo", 5), "control_request interrupt")
					}()
				})
			}
		},
	}
	out5, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "worker-demo",
		TaskID:  "tsk-5",
		Prompt:  "INTERRUPT_WAIT long operation",
	}, sinkInt)
	must(err, "interrupt turn")
	fmt.Printf("    status=%s report=%q worker_still_alive_pids=%v\n", out5.Status, out5.Report, adp.OwnedPIDs())
	if len(adp.OwnedPIDs()) != 1 {
		must(errors.New("worker died after control_request interrupt"), "worker alive after interrupt")
	}

	// 6. Sleep -> verify 0 worker processes & lease released!
	fmt.Println("\n[6] Sleep -> 0 Worker Processes + Lease Released")
	oldPID := start1.PID
	must(adp.Sleep(ctx, "worker-demo"), "Sleep")
	if len(adp.OwnedPIDs()) != 0 {
		must(fmt.Errorf("expected 0 owned PIDs after Sleep, got %v", adp.OwnedPIDs()), "owned PIDs after sleep")
	}
	if procExists(oldPID) {
		must(fmt.Errorf("old worker PID %d still alive in /proc", oldPID), "proc check after sleep")
	}
	if _, lerr := ds.GetSessionLease(sid); !errors.Is(lerr, store.ErrNotFound) {
		must(fmt.Errorf("expected ErrNotFound lease after Sleep, got %v", lerr), "lease after sleep")
	}
	fmt.Printf("    owned_pids=%v old_pid_%d_alive=%v lease=released\n", adp.OwnedPIDs(), oldPID, procExists(oldPID))

	// 7. StartOrWake (--resume) -> delta cost (no double count) + cost-reset C6 event
	fmt.Println("\n[7] StartOrWake (--resume) -> Delta Cost + Cost-Reset C6 Event")
	wake, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "worker-demo",
		SessionID:       "ses-demo",
		NativeSessionID: sid,
		WorkDir:         *workDir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          policy,
	})
	must(err, "resume StartOrWake")
	fmt.Printf("    resumed=%v new_pid=%d lease_token=%d\n", wake.Resumed, wake.PID, wake.LeaseToken)

	out6, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "worker-demo",
		TaskID:  "tsk-6",
		Prompt:  "RECALL after sleep",
	}, nil)
	must(err, "post-resume turn")
	assertNear(out6.UsageDelta.CostUSD, 0.000600, "post-resume delta (no double counting)")
	fmt.Printf("    post-resume turn delta_usd=$%.6f (persisted watermark prevented double count)\n", out6.UsageDelta.CostUSD)

	var resetEvent *adapter.Event
	sinkReset := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerHarness && ev.Type == "cost.watermark_reset" {
				evCopy := ev
				resetEvent = &evCopy
			}
		},
	}
	out7, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "worker-demo",
		TaskID:  "tsk-7",
		Prompt:  "COST_RESET verify watermark reset",
	}, sinkReset)
	must(err, "cost reset turn")
	assertNear(out7.UsageDelta.CostUSD, 0.000500, "cost reset delta must equal curTotal (not 0)")
	if resetEvent == nil {
		must(errors.New("missing cost.watermark_reset C6 event"), "cost reset event")
	}
	fmt.Printf("    cost_reset delta_usd=$%.6f C6_event=%s payload=%v\n", out7.UsageDelta.CostUSD, resetEvent.Type, resetEvent.Payload)

	// 8. AttachPTY handoff (headless stopped first, lease contention rejected, omits --disable-slash-commands)
	fmt.Println("\n[8] AttachPTY Handoff (stop headless first, lease contention, interactive flags)")
	adpOther, err := claudecode.New(claudecode.Config{
		Binary:   *fakeBin,
		Store:    ds,
		LeaseTTL: 10 * time.Second,
	})
	must(err, "new second adapter for contention check")
	if err := adpOther.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "other-caller",
		NativeSessionID: sid,
		WorkDir:         *workDir,
		Policy:          policy,
	}); !errors.Is(err, store.ErrLeaseHeld) {
		must(fmt.Errorf("expected ErrLeaseHeld when headless lease held by another adapter, got %v", err), "cross-holder PTY contention")
	}
	fmt.Printf("    cross-holder AttachPTY while headless awake: rejected with %v\n", store.ErrLeaseHeld)

	// Now attach PTY on the SAME adapter that owns the live headless worker:
	// it must stop the headless worker cleanly FIRST, acquire "pty" lease, run interactive without --disable-slash-commands, and release lease!
	var ptyOut bytes.Buffer
	var ptyArgs []string
	var contendedErr error
	adpSame, err := claudecode.New(claudecode.Config{
		Binary:   *fakeBin,
		Store:    ds,
		LeaseTTL: 10 * time.Second,
		PTYRunner: func(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
			ptyArgs = slices.Clone(cmd.Args)
			if len(adp.OwnedPIDs()) != 0 {
				return fmt.Errorf("headless worker still alive: %v", adp.OwnedPIDs())
			}
			_, contendedErr = adpOther.StartOrWake(pctx, adapter.StartOrWakeReq{
				AgentID:         "worker-contender",
				NativeSessionID: sid,
				WorkDir:         *workDir,
				WakeMode:        adapter.WakeModeResume,
				Policy:          policy,
			})
			cmd.Stdin = strings.NewReader("interactive check\n/exit\n")
			cmd.Stdout = &ptyOut
			cmd.Stderr = &bytes.Buffer{}
			return cmd.Run()
		},
	})
	must(err, "new pty runner adapter")
	// First let adp itself stop its live headless worker via adp.AttachPTY with direct pipes,
	// and then run adpSame.AttachPTY to verify interactive args + in-flight lease contention.
	var directPTYOut bytes.Buffer
	must(adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "worker-demo",
		NativeSessionID: sid,
		WorkDir:         *workDir,
		Policy:          policy,
		Stdin:           strings.NewReader("direct interactive handoff\n/exit\n"),
		Stdout:          &directPTYOut,
		Stderr:          &bytes.Buffer{},
	}), "direct AttachPTY stopping headless first")
	if len(adp.OwnedPIDs()) != 0 {
		must(fmt.Errorf("expected 0 owned PIDs after direct AttachPTY, got %v", adp.OwnedPIDs()), "PIDs after direct PTY")
	}
	if !strings.Contains(directPTYOut.String(), "slash_disabled=false") {
		must(fmt.Errorf("direct PTY expected slash_disabled=false, got %q", directPTYOut.String()), "direct PTY slash commands")
	}
	must(adpSame.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "worker-demo",
		NativeSessionID: sid,
		WorkDir:         *workDir,
		Policy:          policy,
	}), "AttachPTY contention check")
	if !errors.Is(contendedErr, store.ErrLeaseHeld) {
		must(fmt.Errorf("expected ErrLeaseHeld during PTY, got %v", contendedErr), "headless contention during PTY")
	}
	if slices.Contains(ptyArgs, "--disable-slash-commands") || slices.Contains(ptyArgs, "-p") {
		must(fmt.Errorf("interactive PTY args must omit -p and --disable-slash-commands: %v", ptyArgs), "PTY args")
	}
	fmt.Printf("    headless stopped before PTY: ok (owned_pids=%v)\n    PTY args=%v\n    headless StartOrWake during PTY: rejected with %v\n    PTY stdout=%q\n", adp.OwnedPIDs(), ptyArgs, contendedErr, strings.TrimSpace(directPTYOut.String()))

	// 9. Fork (deterministic UUID, source unmutated)
	fmt.Println("\n[9] Fork (--resume <src> --fork-session --session-id <dst>)")
	forkID := uuid.NewString()
	forkResp, err := adp.Fork(ctx, adapter.ForkReq{
		SourceNativeID: sid,
		TargetNativeID: forkID,
		WorkDir:        *workDir,
		Policy:         policy,
		Prompt:         "REMEMBER:FORK-BRANCH-99",
	})
	must(err, "Fork")
	if forkResp.NativeSessionID != forkID {
		must(fmt.Errorf("fork UUID mismatch: got %q want %q", forkResp.NativeSessionID, forkID), "fork UUID")
	}

	// Verify invocations log had zero leaked TMUX/TMUX_PANE/CLAUDECODE in headless mode.
	invBytes, err := os.ReadFile(filepath.Join(*stateDir, "invocations.jsonl"))
	must(err, "read invocations.jsonl")
	invCount := 0
	for _, ln := range strings.Split(strings.TrimSpace(string(invBytes)), "\n") {
		if ln == "" {
			continue
		}
		var rec map[string]any
		must(json.Unmarshal([]byte(ln), &rec), "parse invocation")
		invCount++
		if pm, _ := rec["print_mode"].(bool); pm {
			if rec["tmux"] != nil || rec["tmux_pane"] != nil || rec["claudecode"] != nil {
				must(fmt.Errorf("headless env leaked in invocation: %v", rec), "env hygiene")
			}
		}
	}
	fmt.Printf("    fork_uuid=%s verified_invocations=%d env_hygiene=clean\n", forkResp.NativeSessionID, invCount)
	fmt.Println("\nALL DEMO CHECKS PASSED")
}
