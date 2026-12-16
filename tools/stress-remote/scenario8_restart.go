package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

// isTransientDriverLostSnapshotBlock reports whether the agent is parked on the transient
// driver-loss snapshot_failed block.
func isTransientDriverLostSnapshotBlock(det store.AgentDetail) bool {
	if !det.Agent.Blocked || det.Agent.BlockedKind != "snapshot_failed" {
		return false
	}
	p := strings.ToLower(det.Agent.BlockedPayloadJSON)
	return strings.Contains(p, `"transient":true`) && strings.Contains(p, `"cause":"driver_unavailable"`)
}

// runScenario8 restarts the daemon while at least one agent is parked on a transient
// driver-lost snapshot block, and requires the block to be cleared after the restart (no
// agent may stay blocked forever) and the agent to complete a follow-up turn.
//
// Sequence: start in-flight turns on every agent, SIGKILL the driver, poll until an agent
// is parked on the transient block, then immediately SIGKILL and restart the daemon.
func runScenario8(
	ctx context.Context,
	cfg HarnessConfig,
	daemon *IsolatedDaemon,
	client *api.Client,
	metrics *tierMetrics,
	agents []*managedAgentState,
) ScenarioResult {
	start := time.Now()
	res := ScenarioResult{
		Number:      8,
		Name:        "daemon_restart_while_parked_on_driver_lost_block",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	var mu sync.Mutex
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		mu.Lock()
		res.Errors++
		res.ErrorByKind[kind]++
		if len(res.Evidence) < 25 {
			res.Evidence = append(res.Evidence, msg)
		}
		mu.Unlock()
	}
	fail := func() ScenarioResult {
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}

	// The driver loss must land INSIDE a turn-boundary snapshot RPC to park an agent, which is a
	// narrow window. Sweep the kill offset across a few rounds; each round that misses lets the
	// driver reconnect and the agents settle before the next one.
	var parked []*managedAgentState
	parkedRound := 0
	const rounds = 5
	for round := 0; round < rounds && len(parked) == 0 && ctx.Err() == nil; round++ {
		drvPID, found := daemon.DriverChildPID()
		if !found || drvPID <= 0 {
			addErr("other", fmt.Sprintf("could not locate driver child PID under daemon pid=%d", daemon.PID()))
			return fail()
		}
		var submitWG sync.WaitGroup
		for _, a := range agents {
			a := a
			submitWG.Add(1)
			go func() {
				defer submitWG.Done()
				// The file name and content carry the round, so a file captured by an earlier
				// round's ordinary turn-boundary snapshot can never satisfy a later round's check.
				prompt := fmt.Sprintf("MARKER:s8-midturn-a%02d-r%d WRITE:turns/a%02d_s8_midturn_r%d.txt:midturn_r%d SLEEP_MS:3000", a.Index, round, a.Index, round, round)
				_, _ = client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
					SenderID: "stress-harness", Urgency: "immediate", Body: prompt, CreateTask: true,
				})
			}()
		}
		submitWG.Wait()
		time.Sleep(time.Duration(2600+round*250) * time.Millisecond)

		if err := syscall.Kill(drvPID, syscall.SIGKILL); err != nil {
			addErr("other", fmt.Sprintf("SIGKILL driver pid=%d failed: %v", drvPID, err))
			return fail()
		}

		// Poll fast for agents parked on the transient block; restart the daemon on the first hit.
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) && len(parked) == 0 {
			for _, a := range agents {
				det, err := client.GetAgent(ctx, a.AgentID)
				if err == nil && isTransientDriverLostSnapshotBlock(det) {
					parked = append(parked, a)
					parkedRound = round
				}
			}
			if len(parked) == 0 {
				time.Sleep(100 * time.Millisecond)
			}
		}
		if len(parked) == 0 {
			waitForDriverAndAgentsSettled(ctx, cfg, daemon, client, drvPID)
		}
	}
	if len(parked) == 0 {
		addErr("other", fmt.Sprintf("no agent was parked on a transient driver-lost snapshot block in %d rounds; scenario not exercised", rounds))
		return fail()
	}
	res.Notes = append(res.Notes, fmt.Sprintf("%d/%d agents parked on transient block at restart", len(parked), len(agents)))

	if err := daemon.KillSIGKILL(); err != nil {
		addErr("other", fmt.Sprintf("SIGKILL daemon failed: %v", err))
		return fail()
	}
	time.Sleep(500 * time.Millisecond)
	if err := daemon.Start(ctx); err != nil {
		addErr(classifyErrorKind(err), fmt.Sprintf("restart daemon failed: %v", err))
		return fail()
	}
	res.Notes = append(res.Notes, fmt.Sprintf("restarted daemon pid=%d", daemon.PID()))

	// Every previously parked agent must leave the transient block without operator action.
	var wg sync.WaitGroup
	for _, a := range parked {
		a := a
		wg.Add(1)
		go func() {
			defer wg.Done()
			metrics.recordOp()
			mu.Lock()
			res.Operations++
			mu.Unlock()
			cleared := false
			until := time.Now().Add(cfg.RecoveryTimeout)
			for time.Now().Before(until) {
				det, err := client.GetAgent(ctx, a.AgentID)
				if err == nil && !isTransientDriverLostSnapshotBlock(det) {
					cleared = true
					break
				}
				time.Sleep(500 * time.Millisecond)
			}
			if !cleared {
				addErr("snapshot_failed", fmt.Sprintf("%s still parked on transient snapshot block %s after daemon restart", a.Name, cfg.RecoveryTimeout))
				return
			}
			// The block was cleared; now prove the parked turn's work was CAPTURED, not just
			// unblocked: its mid-turn file must be in the recovered workspace snapshot.
			midRel := fmt.Sprintf("turns/a%02d_s8_midturn_r%d.txt", a.Index, parkedRound)
			if diffRep, derr := client.DiffAgentWorkspace(ctx, a.AgentID); derr != nil {
				addErr("snapshot_failed", fmt.Sprintf("%s s8 post-recovery diff failed: %v", a.Name, derr))
				return
			} else if !diffContainsFile(diffRep, midRel) {
				addErr("snapshot_failed", fmt.Sprintf("%s s8 recovered snapshot is missing parked mid-turn file %s (snap=%s)", a.Name, midRel, diffRep.CandidateSnapshotID))
				return
			}
			a.addExpectedFile(midRel, fmt.Sprintf("midturn_r%d", parkedRound))

			rel := fmt.Sprintf("turns/a%02d_s8_followup.txt", a.Index)
			val := fmt.Sprintf("agent_%02d_s8_followup", a.Index)
			marker := fmt.Sprintf("s8-followup-a%02d", a.Index)
			deliv, derr := client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
				SenderID: "stress-harness", Urgency: "immediate",
				Body: fmt.Sprintf("MARKER:%s WRITE:%s:%s CHECK_FILES:%s", marker, rel, val, midRel), CreateTask: true,
			})
			if derr != nil {
				addErr(classifyErrorKind(derr), fmt.Sprintf("%s s8 follow-up deliver failed: %v", a.Name, derr))
				return
			}
			tk, _, werr := waitForTaskCompletion(ctx, client, a.AgentID, deliv.TaskID, cfg.RecoveryTimeout+cfg.TurnTimeout, metrics)
			if werr != nil {
				addErr(classifyErrorKind(werr), fmt.Sprintf("%s s8 follow-up turn failed: %v", a.Name, werr))
				return
			}
			a.CompletedTasks[tk.ID] = true
			if tk.SnapshotID == "" {
				addErr("snapshot_failed", fmt.Sprintf("%s s8 follow-up missing snapshot_id", a.Name))
				return
			}
			if !strings.Contains(tk.Report, "FILES_MISSING=NONE") {
				addErr("file_missing", fmt.Sprintf("%s s8 follow-up could not see the parked mid-turn file in the sandbox: %q", a.Name, truncateStr(tk.Report, 200)))
				return
			}
			a.LastSnapshotID = tk.SnapshotID
			a.addExpectedFile(rel, val)
			a.addExpectedMarker(marker)
		}()
	}
	wg.Wait()

	if res.Errors > 0 {
		res.Status = "failed"
	}
	res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
	return res
}

// waitForDriverAndAgentsSettled waits (bounded by the recovery timeout) for the driver to come
// back under a new pid and for no agent to remain active or blocked.
func waitForDriverAndAgentsSettled(ctx context.Context, cfg HarnessConfig, daemon *IsolatedDaemon, client *api.Client, oldDrvPID int) {
	until := time.Now().Add(cfg.RecoveryTimeout)
	for time.Now().Before(until) && ctx.Err() == nil {
		reconnected := false
		if st, err := client.Status(ctx); err == nil {
			for _, d := range st.SandboxDrivers {
				if d.Name == cfg.DriverName && d.State == "ok" {
					if pid, ok := daemon.DriverChildPID(); ok && pid > 0 && pid != oldDrvPID {
						reconnected = true
					}
				}
			}
		}
		busy := 0
		if list, err := client.ListAgents(ctx, store.AgentFilter{IncludeRetired: false}); err == nil {
			for _, ag := range list {
				if ag.State == store.AgentStateActive || ag.Blocked {
					busy++
				}
			}
		}
		if reconnected && busy == 0 {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}
