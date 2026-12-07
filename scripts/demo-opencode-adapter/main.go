package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/adapter/opencode"
	"github.com/tchoi2/tawl/internal/store"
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
	fakeBin := flag.String("fake-opencode", "", "path to fake-opencode binary")
	workDir := flag.String("work-dir", "", "isolated workspace directory")
	dbPath := flag.String("db", "", "path to isolated daemon.db")
	stateDir := flag.String("state-dir", "", "path to shared fake-opencode state dir")
	flag.Parse()

	if *fakeBin == "" || *workDir == "" || *dbPath == "" || *stateDir == "" {
		fmt.Fprintln(os.Stderr, "usage: demo-opencode-adapter --fake-opencode <bin> --work-dir <dir> --db <path> --state-dir <dir>")
		os.Exit(2)
	}

	ds, err := store.OpenDaemonStore(*dbPath)
	must(err, "open daemon store")
	defer func() { _ = ds.Close() }()

	reg := adapter.NewRegistry()
	var (
		ptyHookMu sync.Mutex
		ptyHook   func(ctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error
	)
	sharedAdp, err := opencode.New(opencode.Config{
		Binary:         *fakeBin,
		Standalone:     false,
		Store:          ds,
		LeaseTTL:       10 * time.Second,
		StartupTimeout: 5 * time.Second,
		SleepTimeout:   5 * time.Second,
		PTYRunner: func(ctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
			ptyHookMu.Lock()
			h := ptyHook
			ptyHookMu.Unlock()
			if h != nil {
				return h(ctx, cmd, req)
			}
			cmd.Stdin = req.Stdin
			cmd.Stdout = req.Stdout
			cmd.Stderr = req.Stderr
			return cmd.Run()
		},
	})
	must(err, "new shared opencode adapter")
	defer func() { _ = sharedAdp.Close() }()
	must(reg.Register(sharedAdp), "register opencode adapter")

	desc, ok := reg.Descriptor(opencode.HarnessID)
	if !ok {
		must(errors.New("descriptor missing"), "registry lookup")
	}
	fmt.Printf("== Registered HarnessDescriptor: id=%s loop=%s instructions=%s caps=%+v\n",
		desc.HarnessID, desc.LoopLocation, desc.InstructionFile, desc.Capabilities)

	ctx := context.Background()
	sharedPolicy := adapter.PolicyProfile{
		Model:          "anthropic/fake-model-v2",
		PermissionMode: "bypassPermissions",
		AllowedTools:   []string{"Read", "Bash"},
		MCPConfigJSON:  `{"mcpServers":{}}`,
		SettingsJSON:   `{"compaction":{"compact_at":"80%","keep_tail":"24k"},"tool_output":{"shell_bytes":32768}}`,
		Trimmed:        true,
		ReportCapBytes: 2048,
		Env: map[string]string{
			"FAKE_OPENCODE_STATE_DIR": *stateDir,
		},
	}

	// 1. Shared-server mode: 2 agents share 1 isolated & authenticated opencode serve PID; sleeping agent-b preserves shared server.
	fmt.Println("\n[1] Shared-Server Mode: Isolated Root + Auth (E2) + 2 Agents Share 1 PID")
	startA, err := sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "shared-agent-a",
		SessionID: "ses-shared-a",
		Title:     "shared-a",
		WorkDir:   *workDir,
		WakeMode:  adapter.WakeModeFresh,
		Policy:    sharedPolicy,
	})
	must(err, "StartOrWake shared-agent-a")

	// E2: Unauthenticated GET /api/info MUST return HTTP 401!
	unauthResp, err := http.Get(sharedAdp.SharedServerURL() + "/api/info")
	must(err, "unauth GET /api/info")
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		must(fmt.Errorf("expected HTTP 401 unauthenticated on /api/info, got %d", unauthResp.StatusCode), "E2 unauth 401")
	}

	// Agent B has distinct per-session policy (DisallowedTools: ["Bash"], AllowedTools: ["Read"]) on SAME shared server!
	restrictedPolicy := sharedPolicy
	restrictedPolicy.AllowedTools = []string{"Read"}
	restrictedPolicy.DisallowedTools = []string{"Bash"}

	startB, err := sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "shared-agent-b",
		SessionID: "ses-shared-b",
		Title:     "shared-b",
		WorkDir:   *workDir,
		WakeMode:  adapter.WakeModeFresh,
		Policy:    restrictedPolicy,
	})
	must(err, "StartOrWake shared-agent-b")
	if startA.PID <= 0 || startA.PID != startB.PID {
		must(fmt.Errorf("expected same shared server PID, got a=%d b=%d", startA.PID, startB.PID), "shared PID")
	}
	sharedRoot := sharedAdp.SharedServerRoot()
	fmt.Printf("    shared_server_pid=%d owned_pids=%v url=%s unauth_status=%d isolated_root=%s\n",
		startA.PID, sharedAdp.OwnedPIDs(), sharedAdp.SharedServerURL(), unauthResp.StatusCode, sharedRoot)

	// B1 Policy enforcement: restricted agent-b blocks shell/bash/mcp_* while allowing read;
	// and incompatible server-level MCP config fails closed with ErrPolicyMismatchSharedServer!
	fmt.Println("\n[1b] Policy Enforcement (B1): DisallowedTools=[Bash] Blocked + ErrPolicyMismatchSharedServer + ReportCapBytes")
	outDenyShell, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-b",
		TaskID:  "tsk-b-deny-shell",
		Prompt:  "TOOL:shell",
	}, nil)
	must(err, "agent-b TOOL:shell")
	if !strings.Contains(outDenyShell.Report, "TOOL_DENIED:shell") {
		must(fmt.Errorf("expected TOOL_DENIED:shell, got %q", outDenyShell.Report), "B1 deny shell")
	}
	outDenyMCP, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-b",
		TaskID:  "tsk-b-deny-mcp",
		Prompt:  "TOOL:mcp_secret_tool",
	}, nil)
	must(err, "agent-b TOOL:mcp_secret_tool")
	if !strings.Contains(outDenyMCP.Report, "TOOL_DENIED:mcp_secret_tool") {
		must(fmt.Errorf("expected TOOL_DENIED:mcp_secret_tool, got %q", outDenyMCP.Report), "B1 deny mcp")
	}
	outAllowRead, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-b",
		TaskID:  "tsk-b-allow-read",
		Prompt:  "TOOL:read",
	}, nil)
	must(err, "agent-b TOOL:read")
	if !strings.Contains(outAllowRead.Report, "TOOL_OK:read") {
		must(fmt.Errorf("expected TOOL_OK:read, got %q", outAllowRead.Report), "B1 allow read")
	}

	mismatchPolicy := sharedPolicy
	mismatchPolicy.MCPConfigJSON = `{"mcpServers":{"distinct-mcp":{"enabled":true}}}`
	_, mismatchErr := sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "shared-agent-mismatch",
		WorkDir:  *workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   mismatchPolicy,
	})
	if !errors.Is(mismatchErr, opencode.ErrPolicyMismatchSharedServer) {
		must(fmt.Errorf("expected ErrPolicyMismatchSharedServer, got %v", mismatchErr), "B1 shared mismatch")
	}

	outCap, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-b",
		TaskID:  "tsk-b-cap",
		Prompt:  "BIG_REPORT",
	}, nil)
	must(err, "agent-b BIG_REPORT")
	if !outCap.ReportTruncated || len(outCap.Report) > 2048 {
		must(fmt.Errorf("ReportCapBytes=2048 failed: truncated=%v len=%d", outCap.ReportTruncated, len(outCap.Report)), "B1 report cap")
	}
	fmt.Printf("    shell=%q mcp=%q read=%q mismatch=%v report_cap_len=%d truncated=%v\n",
		outDenyShell.Report, outDenyMCP.Report, outAllowRead.Report, mismatchErr, len(outCap.Report), outCap.ReportTruncated)

	outA1, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-a",
		TaskID:  "tsk-a1",
		Prompt:  "REMEMBER:ORION-7",
	}, nil)
	must(err, "agent-a turn 1")
	assertNear(outA1.UsageDelta.CostUSD, 0.001200, "agent-a turn 1 delta")

	// Sleep agent-b; shared server MUST stay alive for agent-a!
	must(sharedAdp.Sleep(ctx, "shared-agent-b"), "Sleep shared-agent-b")
	if _, lerr := ds.GetSessionLease(startB.SessionKey); !errors.Is(lerr, store.ErrNotFound) {
		must(fmt.Errorf("expected agent-b lease released, got %v", lerr), "agent-b lease after sleep")
	}
	if pids := sharedAdp.OwnedPIDs(); len(pids) != 1 || pids[0] != startA.PID {
		must(fmt.Errorf("expected shared server PID %d alive after sleeping agent-b, got %v", startA.PID, pids), "shared server alive")
	}
	fmt.Printf("    agent-a=%q; after Sleep(agent-b): owned_pids=%v (shared server preserved)\n",
		outA1.Report, sharedAdp.OwnedPIDs())

	// 2. Warm turn on shared-agent-a (delta cost)
	fmt.Println("\n[2] Warm Turn on Same Session (Delta Cost)")
	outA2, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-a",
		TaskID:  "tsk-a2",
		Prompt:  "RECALL",
	}, nil)
	must(err, "warm turn 2")
	assertNear(outA2.UsageDelta.CostUSD, 0.000600, "warm turn 2 delta")
	if !strings.Contains(outA2.Report, "ORION-7") {
		must(fmt.Errorf("missing ORION-7 in %q", outA2.Report), "warm recall")
	}
	fmt.Printf("    status=%s report=%q delta_usd=$%.6f\n", outA2.Status, outA2.Report, outA2.UsageDelta.CostUSD)

	// 3. Mid-turn steer + active-turn guard (D2.8)
	fmt.Println("\n[3] Mid-Turn Steer (delivery=steer) + Active-Turn Guard (D2.8)")
	var steerOnce sync.Once
	var fuErr, pkErr, stErr error
	sinkSteer := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				steerOnce.Do(func() {
					fuErr = sharedAdp.Deliver(ctx, adapter.DeliverReq{AgentID: "shared-agent-a", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "hold"})
					pkErr = sharedAdp.Deliver(ctx, adapter.DeliverReq{AgentID: "shared-agent-a", Mode: adapter.ModePark, Urgency: adapter.UrgencyPassive, Body: "park"})
					stErr = sharedAdp.Deliver(ctx, adapter.DeliverReq{AgentID: "shared-agent-a", Mode: adapter.ModeSteer, Urgency: adapter.UrgencyImmediate, Body: "SKIP_STEP2_NOW"})
				})
			}
		},
	}
	outA3, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-a",
		TaskID:  "tsk-a3",
		Prompt:  "STEER_WAIT run step 1 then step 2",
	}, sinkSteer)
	must(err, "steer turn")
	if !errors.Is(fuErr, adapter.ErrTurnActive) || !errors.Is(pkErr, adapter.ErrTurnActive) || stErr != nil {
		must(fmt.Errorf("active-turn guard mismatch: follow_up=%v park=%v steer=%v", fuErr, pkErr, stErr), "active-turn guard")
	}
	if !strings.Contains(outA3.Report, "STEERED:SKIP_STEP2_NOW") {
		must(fmt.Errorf("expected steered reply, got %q", outA3.Report), "steer reply")
	}
	fmt.Printf("    follow_up=%v park=%v steer=ok report=%q delta_usd=$%.6f\n", fuErr, pkErr, outA3.Report, outA3.UsageDelta.CostUSD)

	// 4. Permission block + approve (HTTP /api/session/{id}/permission/{reqID}/reply)
	fmt.Println("\n[4] Permission Block + Approve (HTTP v2 Permission Endpoint)")
	var sawBlocked, sawResumed bool
	sinkPerm := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
				sawBlocked = true
				reqID, _ := ev.Payload["request_id"].(string)
				fmt.Printf("    event=%s kind=%v request_id=%s tool=%v\n", ev.Type, ev.Payload["kind"], reqID, ev.Payload["tool_name"])
				must(sharedAdp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID:   "shared-agent-a",
					RequestID: reqID,
					Behavior:  adapter.PermissionAllow,
				}), "RespondPermission allow")
			}
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.resumed" {
				sawResumed = true
			}
		},
	}
	outA4, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-a",
		TaskID:  "tsk-a4",
		Prompt:  "ASK_PERM run shell",
	}, sinkPerm)
	must(err, "permission turn")
	if !sawBlocked || !sawResumed || !strings.Contains(outA4.Report, "PERM_APPROVED") {
		must(fmt.Errorf("perm flow failed blocked=%v resumed=%v report=%q", sawBlocked, sawResumed, outA4.Report), "permission flow")
	}
	fmt.Printf("    resumed=%v report=%q delta_usd=$%.6f\n", sawResumed, outA4.Report, outA4.UsageDelta.CostUSD)

	// 5. Fenced Interrupt (stale expectedTurn no-op, active turn interrupted cleanly via POST /api/session/{id}/interrupt)
	fmt.Println("\n[5] Fenced Interrupt (Stale No-Op + Active Interrupt, Worker Stays Alive)")
	var intOnce sync.Once
	intDone := make(chan struct{})
	var staleIntErr, matchIntErr error
	sinkInt := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				intOnce.Do(func() {
					go func() {
						defer close(intDone)
						staleIntErr = sharedAdp.Interrupt(ctx, "shared-agent-a", 999)
						matchIntErr = sharedAdp.Interrupt(ctx, "shared-agent-a", 5)
					}()
				})
			}
		},
	}
	outA5, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-a",
		TaskID:  "tsk-a5",
		Prompt:  "INTERRUPT_WAIT long op",
	}, sinkInt)
	<-intDone
	must(err, "interrupt turn")
	must(staleIntErr, "stale interrupt")
	must(matchIntErr, "active interrupt")
	fmt.Printf("    stale_turn_999=noop active_turn_5=interrupted status=%s error=%q\n", outA5.Status, outA5.Error)

	// 6. Delta cost across Sleep/Resume + cost.watermark_reset C6 event
	fmt.Println("\n[6] Sleep -> Wake Resume (Persisted Delta Cost) + cost.watermark_reset C6 Event")
	must(sharedAdp.Sleep(ctx, "shared-agent-a"), "Sleep shared-agent-a")
	wakeA, err := sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "shared-agent-a",
		SessionID:       "ses-shared-a",
		NativeSessionID: startA.NativeSessionID,
		WorkDir:         *workDir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          sharedPolicy,
	})
	must(err, "resume shared-agent-a")
	outA6, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-a",
		TaskID:  "tsk-a6",
		Prompt:  "RECALL after sleep",
	}, nil)
	must(err, "post-resume turn")
	assertNear(outA6.UsageDelta.CostUSD, 0.000600, "post-resume delta (no double counting)")
	fmt.Printf("    resumed=%v report=%q delta_usd=$%.6f (no double count)\n", wakeA.Resumed, outA6.Report, outA6.UsageDelta.CostUSD)

	var resetEv *adapter.Event
	sinkReset := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerHarness && ev.Type == "cost.watermark_reset" {
				c := ev
				resetEv = &c
			}
		},
	}
	outA7, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "shared-agent-a",
		TaskID:  "tsk-a7",
		Prompt:  "COST_RESET",
	}, sinkReset)
	must(err, "cost reset turn")
	assertNear(outA7.UsageDelta.CostUSD, 0.000500, "cost reset delta")
	if resetEv == nil {
		must(errors.New("missing cost.watermark_reset event"), "cost.watermark_reset")
	}
	fmt.Printf("    cost_reset delta_usd=$%.6f C6_event=%s payload=%v\n", outA7.UsageDelta.CostUSD, resetEv.Type, resetEv.Payload)

	// 7. AttachPTY single-writer lease handoff (authenticated via OPENCODE_SERVER_PASSWORD in env)
	fmt.Println("\n[7] AttachPTY Single-Writer Lease Handoff (Authenticated via Env)")
	otherAdp, err := opencode.New(opencode.Config{
		Binary:    *fakeBin,
		ServerURL: sharedAdp.SharedServerURL(),
		Store:     ds,
		LeaseTTL:  10 * time.Second,
	})
	must(err, "new contention adapter")
	defer func() { _ = otherAdp.Close() }()

	if err := otherAdp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "other-caller",
		NativeSessionID: startA.NativeSessionID,
		WorkDir:         *workDir,
		Policy:          sharedPolicy,
	}); !errors.Is(err, store.ErrLeaseHeld) {
		must(fmt.Errorf("expected ErrLeaseHeld for cross-holder AttachPTY, got %v", err), "cross-holder PTY")
	}
	fmt.Printf("    cross-holder AttachPTY while headless awake: rejected with %v\n", store.ErrLeaseHeld)

	var ptyArgs []string
	var contendedErr error
	var handoffOut bytes.Buffer
	ptyHookMu.Lock()
	ptyHook = func(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
		ptyArgs = slices.Clone(cmd.Args)
		_, contendedErr = otherAdp.StartOrWake(pctx, adapter.StartOrWakeReq{
			AgentID:         "contender",
			NativeSessionID: startA.NativeSessionID,
			WorkDir:         *workDir,
			WakeMode:        adapter.WakeModeResume,
			Policy:          sharedPolicy,
		})
		cmd.Stdin = req.Stdin
		cmd.Stdout = req.Stdout
		cmd.Stderr = req.Stderr
		return cmd.Run()
	}
	ptyHookMu.Unlock()

	must(sharedAdp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "shared-agent-a",
		NativeSessionID: startA.NativeSessionID,
		WorkDir:         *workDir,
		Policy:          sharedPolicy,
		Stdin:           strings.NewReader("handoff check\n/exit\n"),
		Stdout:          &handoffOut,
		Stderr:          &bytes.Buffer{},
	}), "sharedAdp AttachPTY handoff")

	if !errors.Is(contendedErr, store.ErrLeaseHeld) {
		must(fmt.Errorf("expected ErrLeaseHeld during PTY, got %v", contendedErr), "headless contention during PTY")
	}
	if !strings.Contains(handoffOut.String(), "healthy=true") {
		must(fmt.Errorf("PTY did not authenticate to /api/info: %q", handoffOut.String()), "PTY auth health")
	}
	fmt.Printf("    headless stopped before PTY: ok; PTY args=%v\n    headless StartOrWake during PTY: rejected with %v\n    PTY stdout=%q\n",
		ptyArgs, contendedErr, strings.TrimSpace(handoffOut.String()))

	// 8. Fork without mutating source (strict OpenCode v2 server-assigned fork ID)
	fmt.Println("\n[8] Fork Session via HTTP v2 Endpoint (Source Unmutated)")
	forkResp, err := sharedAdp.Fork(ctx, adapter.ForkReq{
		SourceNativeID: startA.NativeSessionID,
		WorkDir:        *workDir,
		Policy:         sharedPolicy,
	})
	must(err, "Fork")
	forkID := forkResp.NativeSessionID
	if !strings.HasPrefix(forkID, "ses_") || forkID == startA.NativeSessionID {
		must(fmt.Errorf("unexpected fork ID: %q", forkID), "fork ID")
	}

	_, err = sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "shared-agent-fork", NativeSessionID: forkID, WorkDir: *workDir, WakeMode: adapter.WakeModeResume, Policy: sharedPolicy,
	})
	must(err, "wake fork")
	_, err = sharedAdp.RunTask(ctx, adapter.RunTaskReq{AgentID: "shared-agent-fork", TaskID: "tsk-fork-mut", Prompt: "REMEMBER:FORK-BRANCH-99"}, nil)
	must(err, "mutate fork")
	forkCheck, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{AgentID: "shared-agent-fork", TaskID: "tsk-fork-check", Prompt: "RECALL"}, nil)
	must(err, "recall fork")

	_, err = sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "shared-agent-a", NativeSessionID: startA.NativeSessionID, WorkDir: *workDir, WakeMode: adapter.WakeModeResume, Policy: sharedPolicy,
	})
	must(err, "wake source after fork")
	srcCheck, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{AgentID: "shared-agent-a", TaskID: "tsk-src-check", Prompt: "RECALL"}, nil)
	must(err, "recall source")
	if !strings.Contains(srcCheck.Report, "ORION-7") || !strings.Contains(forkCheck.Report, "FORK-BRANCH-99") {
		must(fmt.Errorf("fork isolation broken: src=%q fork=%q", srcCheck.Report, forkCheck.Report), "fork isolation")
	}
	fmt.Printf("    fork_id=%s source_recall=%q fork_recall=%q\n", forkID, srcCheck.Report, forkCheck.Report)
	must(sharedAdp.Close(), "close shared adapter")

	// 9. Standalone isolated mode (--standalone): dedicated server torn down to 0 processes on Sleep!
	fmt.Println("\n[9] Standalone Isolated Mode (Dedicated Server -> 0 Processes on Sleep + XDG Isolation)")
	stdAdp, err := opencode.New(opencode.Config{
		Binary:         *fakeBin,
		Standalone:     true,
		Store:          ds,
		LeaseTTL:       10 * time.Second,
		StartupTimeout: 5 * time.Second,
		SleepTimeout:   5 * time.Second,
	})
	must(err, "new standalone adapter")
	defer func() { _ = stdAdp.Close() }()

	stdPolicy := adapter.PolicyProfile{
		Model:          "anthropic/fake-model-v2",
		PermissionMode: "bypassPermissions",
		ReportCapBytes: 2048,
	}
	stdStart, err := stdAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "standalone-jail-1",
		WorkDir:  *workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   stdPolicy,
	})
	must(err, "standalone StartOrWake")
	stdPID := stdStart.PID
	if stdPID <= 0 || !procExists(stdPID) {
		must(fmt.Errorf("expected live standalone PID, got %d", stdPID), "standalone live PID")
	}
	stdOut1, err := stdAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "standalone-jail-1",
		TaskID:  "tsk-std-1",
		Prompt:  "REMEMBER:SANDBOX-42",
	}, nil)
	must(err, "standalone turn 1")

	must(stdAdp.Sleep(ctx, "standalone-jail-1"), "standalone Sleep")
	if len(stdAdp.OwnedPIDs()) != 0 || procExists(stdPID) {
		must(fmt.Errorf("standalone PID %d survived Sleep (owned=%v)", stdPID, stdAdp.OwnedPIDs()), "standalone teardown")
	}
	fmt.Printf("    standalone_pid=%d report=%q; after Sleep: owned_pids=%v pid_alive=%v (0 processes)\n",
		stdPID, stdOut1.Report, stdAdp.OwnedPIDs(), procExists(stdPID))

	stdWake, err := stdAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "standalone-jail-1",
		NativeSessionID: stdStart.NativeSessionID,
		WorkDir:         *workDir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          stdPolicy,
	})
	must(err, "standalone resume")
	stdOut2, err := stdAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "standalone-jail-1",
		TaskID:  "tsk-std-2",
		Prompt:  "RECALL",
	}, nil)
	must(err, "standalone turn 2")
	assertNear(stdOut2.UsageDelta.CostUSD, 0.000600, "standalone resumed delta")
	if !strings.Contains(stdOut2.Report, "SANDBOX-42") {
		must(fmt.Errorf("standalone recall lost state: %q", stdOut2.Report), "standalone recall")
	}
	must(stdAdp.Sleep(ctx, "standalone-jail-1"), "standalone Sleep 2")
	fmt.Printf("    resumed_new_pid=%d report=%q delta_usd=$%.6f after_sleep_pids=%v\n",
		stdWake.PID, stdOut2.Report, stdOut2.UsageDelta.CostUSD, stdAdp.OwnedPIDs())

	// Verify headless env hygiene, Basic Auth enabled, and XDG isolation on BOTH shared and standalone servers!
	verifyInvocations := func(path string, expectIsolatedRoot string) int {
		b, rerr := os.ReadFile(path)
		must(rerr, "read "+path)
		n := 0
		for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if ln == "" {
				continue
			}
			var rec map[string]any
			must(json.Unmarshal([]byte(ln), &rec), "parse invocation")
			n++
			if rec["mode"] == "serve" {
				if rec["tmux"] != nil || rec["tmux_pane"] != nil || rec["claudecode"] != nil {
					must(fmt.Errorf("headless env leaked in %s: %v", path, rec), "env hygiene")
				}
				if rec["auth_enabled"] != true {
					must(fmt.Errorf("expected auth_enabled=true in %s: %v", path, rec), "auth enabled")
				}
				if rec["opencode_disable_project_config"] != "true" {
					must(fmt.Errorf("expected OPENCODE_DISABLE_PROJECT_CONFIG=true in %s: %v", path, rec), "disable project config")
				}
				for _, k := range []string{"home", "xdg_data_home", "xdg_config_home", "xdg_state_home", "xdg_cache_home", "cwd"} {
					v, _ := rec[k].(string)
					if !strings.HasPrefix(v, expectIsolatedRoot) {
						must(fmt.Errorf("isolated %s=%q outside %q", k, v, expectIsolatedRoot), "xdg isolation")
					}
				}
			}
		}
		return n
	}

	sharedInv := verifyInvocations(filepath.Join(*stateDir, "invocations.jsonl"), sharedRoot)
	stdIsoRoot := filepath.Join(*workDir, ".tawl-opencode", "standalone-jail-1")
	stdInv := verifyInvocations(filepath.Join(stdIsoRoot, "data", "opencode-fake", "invocations.jsonl"), stdIsoRoot)

	fmt.Printf("\n== Verified invocations: shared=%d standalone=%d env_hygiene=clean auth=401_enforced shared_and_standalone_xdg_isolation=verified\n", sharedInv, stdInv)
	fmt.Println("\nALL OPENCODE ADAPTER DEMO CHECKS PASSED")
}
