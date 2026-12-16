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
			prompt := fmt.Sprintf("MARKER:s8-midturn-a%02d WRITE:turns/a%02d_s8_midturn.txt:midturn SLEEP_MS:4000", a.Index, a.Index)
			_, _ = client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
				SenderID: "stress-harness", Urgency: "immediate", Body: prompt, CreateTask: true,
			})
		}()
	}
	submitWG.Wait()
	// Let turns get underway so the driver loss lands around the turn-boundary snapshot.
	time.Sleep(3500 * time.Millisecond)

	if err := syscall.Kill(drvPID, syscall.SIGKILL); err != nil {
		addErr("other", fmt.Sprintf("SIGKILL driver pid=%d failed: %v", drvPID, err))
		return fail()
	}

	// Poll fast for agents parked on the transient block; restart the daemon on the first hit.
	var parked []*managedAgentState
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) && len(parked) == 0 {
		for _, a := range agents {
			det, err := client.GetAgent(ctx, a.AgentID)
			if err == nil && isTransientDriverLostSnapshotBlock(det) {
				parked = append(parked, a)
			}
		}
		if len(parked) == 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if len(parked) == 0 {
		addErr("other", "no agent was parked on a transient driver-lost snapshot block within 90s; scenario not exercised")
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
			rel := fmt.Sprintf("turns/a%02d_s8_followup.txt", a.Index)
			val := fmt.Sprintf("agent_%02d_s8_followup", a.Index)
			marker := fmt.Sprintf("s8-followup-a%02d", a.Index)
			deliv, derr := client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
				SenderID: "stress-harness", Urgency: "immediate",
				Body: fmt.Sprintf("MARKER:%s WRITE:%s:%s", marker, rel, val), CreateTask: true,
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
