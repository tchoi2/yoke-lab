package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

// measureAgentSnapshotBytes sums on-disk Zone 1 snapshot bytes for an agent's remote
// workspace git store (ws_<agentID>-*) and harness-home object store under
// <dataDir>/remote-workspace-objects/.
func measureAgentSnapshotBytes(dataDir, agentID string) int64 {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(agentID) == "" {
		return 0
	}
	root := filepath.Join(dataDir, "remote-workspace-objects")
	var total int64
	if matches, err := filepath.Glob(filepath.Join(root, "ws_"+agentID+"*")); err == nil {
		for _, m := range matches {
			total += dirSizeBytes(m)
		}
	}
	hhDir := filepath.Join(root, "harness-homes", agentID)
	total += dirSizeBytes(hhDir)
	return total
}

func dirSizeBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// runScenario7 executes the end-to-end wt flow on a cloud agent using a completely
// isolated test git worktree and a private isolated tmux server (tmux -L yoke-stress-wt-*,
// unconditionally killed on exit; NEVER touching the user's live tmux server).
func runScenario7(
	ctx context.Context,
	cfg HarnessConfig,
	daemon *IsolatedDaemon,
	client *api.Client,
	metrics *tierMetrics,
) ScenarioResult {
	start := time.Now()
	res := ScenarioResult{
		Number:      7,
		Name:        "wt_e2e_cloud_hook_attach_promote_remove",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		res.Errors++
		res.ErrorByKind[kind]++
		res.Evidence = append(res.Evidence, msg)
	}

	if _, err := exec.LookPath("tmux"); err != nil {
		res.Status = "skipped"
		res.Notes = append(res.Notes, "tmux binary not found on PATH")
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}

	// 1. Create an isolated test git worktree from daemon.RepoDir.
	wtDir := filepath.Join(daemon.RootDir, "wt-e2e-worktree")
	wtBranch := fmt.Sprintf("wt-stress-%s", randomHex(3))
	if out, err := runGitInDir(ctx, daemon.RepoDir, "worktree", "add", "-b", wtBranch, wtDir, "HEAD"); err != nil {
		addErr("other", fmt.Sprintf("git worktree add failed: %v (%s)", err, strings.TrimSpace(out)))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}
	defer func() {
		_, _ = runGitInDir(context.Background(), daemon.RepoDir, "worktree", "remove", "--force", wtDir)
	}()

	// 2. Start a strictly private isolated tmux server (NEVER touching the user's live tmux server).
	tmuxSock := fmt.Sprintf("yoke-stress-wt-%s-%d", sanitizeTmuxSockPart(cfg.RunID), os.Getpid())
	tmuxSession := "stress-wt"
	defer func() {
		killCmd := exec.Command("tmux", "-L", tmuxSock, "kill-server")
		killCmd.Env = stripTmuxEnv(daemon.isolatedEnv())
		_ = killCmd.Run()
		// kill-server leaves the (now dead) socket file behind; remove it so repeated
		// stress runs do not accumulate stale sockets.
		removePrivateTmuxSocket(daemon.isolatedEnv(), tmuxSock)
	}()

	if out, err := runPrivateTmux(ctx, daemon.isolatedEnv(), tmuxSock, "new-session", "-d", "-s", tmuxSession, "-c", wtDir, "sleep", "600"); err != nil {
		addErr("other", fmt.Sprintf("start private tmux server (-L %s) failed: %v (%s)", tmuxSock, err, strings.TrimSpace(out)))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}

	// Discover the private tmux server's socket_path, pid, and pane_id so yoke --window
	// targets STRICTLY our isolated tmux server via TMUX=<socket_path>,<pid>,0.
	infoOut, err := runPrivateTmux(ctx, daemon.isolatedEnv(), tmuxSock,
		"display-message", "-t", tmuxSession, "-p", "#{socket_path},#{pid},0|#{pane_id}")
	if err != nil {
		addErr("other", fmt.Sprintf("query private tmux server info failed: %v (%s)", err, strings.TrimSpace(infoOut)))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}
	parts := strings.SplitN(strings.TrimSpace(infoOut), "|", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
		addErr("other", fmt.Sprintf("unexpected private tmux info output: %q", infoOut))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}
	privateTmuxVal := strings.TrimSpace(parts[0])
	privatePaneVal := strings.TrimSpace(parts[1])
	res.Notes = append(res.Notes, fmt.Sprintf("private tmux -L %s", tmuxSock))

	yokeTmuxEnv := append(stripTmuxEnv(daemon.isolatedEnv()),
		"TMUX="+privateTmuxVal,
		"TMUX_PANE="+privatePaneVal,
	)

	// 3. Run `yoke hook wt-post-create <wtDir> --spawn stress-replay --remote --window --json`.
	metrics.recordOp()
	res.Operations++
	postOut, postErr := runYokeCLI(ctx, daemon.YokeBin, wtDir, yokeTmuxEnv,
		"hook", "wt-post-create", wtDir,
		"--spawn", "stress-replay",
		"--remote",
		"--driver", cfg.DriverName,
		"--window",
		"--json",
	)
	if postErr != nil {
		addErr(classifyErrorKind(postErr), fmt.Sprintf("wt-post-create failed: %v (output=%q)", postErr, truncateStr(postOut, 300)))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}

	var postParsed struct {
		Agent *struct {
			Agent struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"agent"`
		} `json:"agent"`
		TmuxWindow *struct {
			Opened      bool   `json:"opened"`
			OutsideTmux bool   `json:"outside_tmux"`
			WindowID    string `json:"window_id"`
			PaneID      string `json:"pane_id"`
		} `json:"tmux_window"`
	}
	if jerr := json.Unmarshal([]byte(postOut), &postParsed); jerr != nil || postParsed.Agent == nil || postParsed.Agent.Agent.ID == "" {
		addErr("other", fmt.Sprintf("parse wt-post-create JSON failed (err=%v): %q", jerr, truncateStr(postOut, 300)))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}
	aid := postParsed.Agent.Agent.ID
	if postParsed.TmuxWindow == nil || !postParsed.TmuxWindow.Opened || postParsed.TmuxWindow.OutsideTmux {
		addErr("other", fmt.Sprintf("wt-post-create --window did not open window on private tmux server: %+v", postParsed.TmuxWindow))
	} else {
		res.Notes = append(res.Notes, fmt.Sprintf("agent=%s window=%s", aid, postParsed.TmuxWindow.WindowID))
	}

	// Guaranteed cleanup of the Scenario 7 cloud agent so zero sandboxes ever leak.
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if det, gerr := client.GetAgent(cleanCtx, aid); gerr == nil && det.Agent.State != store.AgentStateRetired {
			_, _ = client.RetireAgentWithOptions(cleanCtx, aid, store.RetireCascade, true)
		}
	}()

	// 4. Execute 2 turns with distinct file edits and record snapshot bytes.
	turns := []struct {
		marker string
		rel    string
		val    string
	}{
		{marker: "s7-wt-turn1", rel: "turns/wt_turn1.txt", val: "wt_cloud_edit_1"},
		{marker: "s7-wt-turn2", rel: "turns/wt_turn2.txt", val: "wt_cloud_edit_2"},
	}
	for idx, trn := range turns {
		metrics.recordOp()
		res.Operations++
		beforeBytes := measureAgentSnapshotBytes(daemon.DataDir, aid)
		tStart := time.Now()
		prompt := fmt.Sprintf("MARKER:%s WRITE:%s:%s", trn.marker, trn.rel, trn.val)
		deliv, derr := client.DeliverAgentInbox(ctx, aid, orchestrator.InboxDeliverRequest{
			SenderID:   "stress-harness-wt",
			Urgency:    "immediate",
			Body:       prompt,
			CreateTask: true,
		})
		if derr != nil {
			addErr(classifyErrorKind(derr), fmt.Sprintf("s7 turn %d deliver failed: %v", idx+1, derr))
			res.Status = "failed"
			res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
			return res
		}
		tk, _, werr := waitForTaskCompletion(ctx, client, aid, deliv.TaskID, cfg.TurnTimeout, metrics)
		if werr != nil {
			addErr(classifyErrorKind(werr), fmt.Sprintf("s7 turn %d failed: %v", idx+1, werr))
			res.Status = "failed"
			res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
			return res
		}
		metrics.recordTurn(time.Since(tStart))
		afterBytes := measureAgentSnapshotBytes(daemon.DataDir, aid)
		if delta := afterBytes - beforeBytes; delta >= 0 {
			metrics.recordSnapshotBytes(delta)
		}
		if tk.SnapshotID == "" {
			addErr("snapshot_failed", fmt.Sprintf("s7 turn %d completed without snapshot_id", idx+1))
		}
	}

	// Verify both files exist in diff.
	if diffRep, derr := client.DiffAgentWorkspace(ctx, aid); derr != nil {
		addErr("snapshot_failed", fmt.Sprintf("s7 diff failed: %v", derr))
	} else {
		for _, trn := range turns {
			if !diffContainsFile(diffRep, trn.rel) {
				addErr("file_missing", fmt.Sprintf("s7 diff missing %s", trn.rel))
			}
		}
	}

	// 5. Detach (close initial attach window) and re-attach in a new window on the private tmux server.
	if postParsed.TmuxWindow != nil && postParsed.TmuxWindow.WindowID != "" {
		_, _ = runPrivateTmux(ctx, daemon.isolatedEnv(), tmuxSock, "kill-window", "-t", postParsed.TmuxWindow.WindowID)
		time.Sleep(500 * time.Millisecond)
	}

	metrics.recordOp()
	res.Operations++
	reattachPane, rerr := runPrivateTmux(ctx, daemon.isolatedEnv(), tmuxSock,
		"new-window", "-d", "-t", "="+tmuxSession+":", "-n", "reattach-check", "-c", wtDir,
		"-e", "YOKE_HOME="+daemon.DataDir,
		"-e", "YOKE_SOCKET="+daemon.SocketPath,
		"-e", "YOKE_CONFIG="+daemon.ConfigPath,
		"-P", "-F", "#{pane_id}",
		"--", daemon.YokeBin, "attach", aid,
	)
	reattachPane = strings.TrimSpace(reattachPane)
	if rerr != nil || reattachPane == "" {
		addErr("other", fmt.Sprintf("s7 re-attach window failed: %v (%q)", rerr, reattachPane))
	} else {
		// Poll captured pane for up to 10s until both turn markers render in attach history.
		var captured string
		capDeadline := time.Now().Add(10 * time.Second)
		hasT1, hasT2 := false, false
		for time.Now().Before(capDeadline) {
			out, cerr := runPrivateTmux(ctx, daemon.isolatedEnv(), tmuxSock, "capture-pane", "-t", reattachPane, "-p", "-S", "-200")
			if cerr == nil {
				captured = out
				hasT1 = strings.Contains(captured, "s7-wt-turn1")
				hasT2 = strings.Contains(captured, "s7-wt-turn2")
				if hasT1 && hasT2 {
					break
				}
			}
			time.Sleep(300 * time.Millisecond)
		}
		if !hasT1 || !hasT2 {
			addErr("continuity_mismatch", fmt.Sprintf("s7 re-attach history did not render both turns (hasT1=%v hasT2=%v); pane tail=%q",
				hasT1, hasT2, truncateStr(captured, 320)))
		} else {
			idx1 := strings.Index(captured, "s7-wt-turn1")
			idx2 := strings.Index(captured, "s7-wt-turn2")
			if idx1 < idx2 {
				res.Notes = append(res.Notes, "re-attach history rendered in chronological order")
			} else {
				res.Notes = append(res.Notes, "re-attach history rendered in REVERSE order (known attach-history-order bug)")
				res.Evidence = append(res.Evidence, fmt.Sprintf("s7 re-attach history rendered newest-first: idx(turn1)=%d > idx(turn2)=%d", idx1, idx2))
			}
		}
		// Detach re-attach pane cleanly so its keep-awake lease is released before wt-pre-remove!
		_, _ = runPrivateTmux(ctx, daemon.isolatedEnv(), tmuxSock, "send-keys", "-t", reattachPane, "C-c")
		time.Sleep(400 * time.Millisecond)
		_, _ = runPrivateTmux(ctx, daemon.isolatedEnv(), tmuxSock, "kill-pane", "-t", reattachPane)
		// Wait briefly for attach client disconnect to release any keep-awake lease.
		time.Sleep(1500 * time.Millisecond)
	}

	// 6. Run `yoke hook wt-pre-remove <wtDir>` asserting it REFUSES with unpromoted changes.
	metrics.recordOp()
	res.Operations++
	preOut1, preErr1 := runYokeCLI(ctx, daemon.YokeBin, wtDir, daemon.isolatedEnv(), "hook", "wt-pre-remove", wtDir)
	if preErr1 == nil {
		addErr("other", fmt.Sprintf("s7 wt-pre-remove unexpectedly SUCCEEDED before promote (expected refusal for unpromoted changes): %q", preOut1))
	} else {
		combined := preOut1 + " " + preErr1.Error()
		if !strings.Contains(strings.ToLower(combined), "unpromoted") {
			res.Evidence = append(res.Evidence, fmt.Sprintf("s7 wt-pre-remove refused before promote, reason=%q (expected mention of unpromoted changes)", truncateStr(combined, 240)))
		} else {
			res.Notes = append(res.Notes, "wt-pre-remove refused unpromoted changes")
		}
	}

	// 7. Run `yoke agents promote <id>` to promote verified changes to a branch.
	metrics.recordOp()
	res.Operations++
	promBranch := fmt.Sprintf("wt-promoted-%s", randomHex(3))
	promOut, promErr := runYokeCLI(ctx, daemon.YokeBin, wtDir, daemon.isolatedEnv(),
		"agents", "promote", aid, "--format", "branch", "--branch", promBranch)
	if promErr != nil {
		addErr("other", fmt.Sprintf("s7 promote failed: %v (output=%q)", promErr, truncateStr(promOut, 300)))
	} else {
		res.Notes = append(res.Notes, fmt.Sprintf("promoted to %s", promBranch))
	}

	// 7b. Let the idle agent go to sleep (sandbox destroyed after verified snapshots) so the
	// final wt-pre-remove exercises retire of a Sleeping remote agent with no live executor.
	sleepDeadline := time.Now().Add(90 * time.Second)
	asleep := false
	for time.Now().Before(sleepDeadline) {
		if det, gerr := client.GetAgent(ctx, aid); gerr == nil && det.Agent.State == store.AgentStateSleeping {
			asleep = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if asleep {
		res.Notes = append(res.Notes, "agent was asleep at final wt-pre-remove")
	} else {
		addErr("other", "s7 agent did not reach sleeping before final wt-pre-remove (idle timeout too long?)")
	}

	// 8. Run `yoke hook wt-pre-remove <wtDir>` again asserting it SUCCEEDS and destroys sandbox cleanly.
	metrics.recordOp()
	res.Operations++
	preOut2, preErr2 := runYokeCLI(ctx, daemon.YokeBin, wtDir, daemon.isolatedEnv(), "hook", "wt-pre-remove", wtDir)
	if preErr2 != nil {
		addErr("other", fmt.Sprintf("s7 wt-pre-remove STILL REFUSED after promote (real bug: PromoteAgentWorkspace does not mark snapshot promoted / clear unpromoted diff check): err=%v output=%q",
			preErr2, truncateStr(preOut2, 300)))
		// Retire cleanly via --force-retire so the sandbox is destroyed and never leaks.
		_, _ = runYokeCLI(ctx, daemon.YokeBin, wtDir, daemon.isolatedEnv(), "hook", "wt-pre-remove", wtDir, "--force-retire")
	} else {
		// Check whether wt-pre-remove actually retired/destroyed the remote sandbox.
		time.Sleep(1 * time.Second)
		if det, gerr := client.GetAgent(ctx, aid); gerr == nil {
			sbID := ""
			if det.Environment != nil {
				sbID = strings.TrimSpace(det.Environment.SandboxID)
			}
			if det.Agent.State != store.AgentStateRetired || sbID != "" {
				addErr("retire_failed", fmt.Sprintf("s7 wt-pre-remove succeeded after promote but left agent state=%s sandbox_id=%q alive (requires --force-retire or retire)", det.Agent.State, sbID))
				_, _ = client.RetireAgentWithOptions(ctx, aid, store.RetireCascade, false)
			} else {
				res.Notes = append(res.Notes, "wt-pre-remove succeeded and destroyed sandbox cleanly")
			}
		}
	}

	// Ensure sandbox is completely destroyed before Scenario 7 exits.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		det, gerr := client.GetAgent(ctx, aid)
		if gerr != nil || det.Agent.State == store.AgentStateRetired {
			if det.Environment == nil || strings.TrimSpace(det.Environment.SandboxID) == "" {
				break
			}
		}
		time.Sleep(400 * time.Millisecond)
	}

	if res.Errors > 0 {
		res.Status = "failed"
	}
	res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
	return res
}

func runGitInDir(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// privateTmuxSocketPath returns the filesystem path tmux uses for the named private
// socket (-L name): $TMUX_TMPDIR (default /tmp) / tmux-<uid> / name.
func privateTmuxSocketPath(env []string, sockName string) string {
	base := "/tmp"
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "TMUX_TMPDIR="); ok && strings.TrimSpace(v) != "" {
			base = v
		}
	}
	return filepath.Join(base, fmt.Sprintf("tmux-%d", os.Getuid()), sockName)
}

// removePrivateTmuxSocket deletes the leftover socket file of a private stress tmux
// server. It refuses any name that is not one of this harness' private sockets so it can
// never remove a user's live tmux socket.
func removePrivateTmuxSocket(env []string, sockName string) {
	if !strings.HasPrefix(sockName, "yoke-stress-wt-") {
		return
	}
	_ = os.Remove(privateTmuxSocketPath(env, sockName))
}

func runPrivateTmux(ctx context.Context, baseEnv []string, sockName string, args ...string) (string, error) {
	fullArgs := append([]string{"-L", sockName}, args...)
	cmd := exec.CommandContext(ctx, "tmux", fullArgs...)
	cmd.Env = stripTmuxEnv(baseEnv)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runYokeCLI(ctx context.Context, yokeBin, workDir string, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, yokeBin, args...)
	cmd.Dir = workDir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func stripTmuxEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, "TMUX=") || strings.HasPrefix(kv, "TMUX_PANE=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func sanitizeTmuxSockPart(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "run"
	}
	return b.String()
}
