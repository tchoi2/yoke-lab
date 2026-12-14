package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/orchestrator"
)

func runAgentsRewind(ctx context.Context, cli *api.Client, args []string, out io.Writer) error {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"code":                  true,
		"conversation":          true,
		"both":                  true,
		"undo":                  true,
		"list":                  true,
		"discard-unsnapshotted": true,
		"json":                  true,
	})
	fs := flag.NewFlagSet("agents rewind", flag.ContinueOnError)
	fs.SetOutput(out)
	toFlag := fs.String("to", "", "Target turn or snapshot (turn:N or snap:ID)")
	codeFlag := fs.Bool("code", false, "Rewind workspace files only (note: local snapshots do not persist across daemon restarts)")
	convFlag := fs.Bool("conversation", false, "Rewind conversation transcript only (forks session at turn N)")
	bothFlag := fs.Bool("both", false, "Rewind both workspace files and conversation atomically")
	undoFlag := fs.Bool("undo", false, "Undo the latest rewind checkpoint")
	listFlag := fs.Bool("list", false, "List available rewind turn checkpoints")
	discardFlag := fs.Bool("discard-unsnapshotted", false, "Discard unsnapshotted changes if pre-rewind snapshot fails (records work_lost)")
	asJSON := fs.Bool("json", false, "Output JSON")

	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	agentID := ""
	if len(pos) > 0 {
		agentID = strings.TrimSpace(pos[0])
	}
	if agentID == "" {
		return fmt.Errorf("usage: tawl agents rewind <agent-id> [--to turn:N|snap:ID] [--code|--conversation|--both] [--undo] [--list] [--discard-unsnapshotted] [--json]")
	}

	modeCount := 0
	var mode orchestrator.RewindMode
	if *codeFlag {
		modeCount++
		mode = orchestrator.RewindModeCode
	}
	if *convFlag {
		modeCount++
		mode = orchestrator.RewindModeConversation
	}
	if *bothFlag {
		modeCount++
		mode = orchestrator.RewindModeBoth
	}
	if modeCount > 1 {
		return fmt.Errorf("specify at most one of --code, --conversation, or --both")
	}

	if *undoFlag {
		if strings.TrimSpace(*toFlag) != "" {
			return fmt.Errorf("--undo cannot be combined with --to")
		}
		res, err := cli.UndoRewindAgent(ctx, agentID, orchestrator.UndoRewindRequest{
			DiscardUnsnapshotted: *discardFlag,
			Actor:                "cli",
		})
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeAgentRewindResult(out, res)
		return nil
	}

	target := strings.TrimSpace(*toFlag)
	if *listFlag || target == "" {
		pts, err := cli.ListRewindPoints(ctx, agentID, 50)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(pts, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeAgentRewindPoints(out, pts, time.Now().UTC())
		return nil
	}

	res, err := cli.RewindAgent(ctx, agentID, orchestrator.RewindRequest{
		Target:               target,
		Mode:                 mode,
		DiscardUnsnapshotted: *discardFlag,
		Actor:                "cli",
	})
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(out, string(b))
		return nil
	}
	writeAgentRewindResult(out, res)
	return nil
}

func writeAgentRewindPoints(w io.Writer, resp orchestrator.RewindPointsResponse, now time.Time) {
	fmt.Fprintf(w, "Rewind points for %s", sanitizeForTerminal(resp.AgentID))
	if resp.ActiveSessionID != "" {
		fmt.Fprintf(w, " (session %s)", sanitizeForTerminal(resp.ActiveSessionID))
	}
	if resp.CurrentSnapID != "" {
		fmt.Fprintf(w, " [current snap: %s]", sanitizeForTerminal(resp.CurrentSnapID))
	}
	fmt.Fprintln(w)
	if resp.LatestUndoable != nil {
		u := resp.LatestUndoable
		fmt.Fprintf(w, "  Undo available: rewind %s (mode=%s, turn=%d, %s) -> run: tawl agents rewind %s --undo\n",
			sanitizeForTerminal(u.ID), sanitizeForTerminal(u.Mode), u.TargetTurn,
			formatRelativeTime(u.CreatedAt, now), sanitizeForTerminal(resp.AgentID))
	}
	if resp.LatestUndone != nil && strings.TrimSpace(resp.LatestUndone.PreUndoSnapshotID) != "" {
		r := resp.LatestUndone
		fmt.Fprintf(w, "  Redo available: pre-undo snap %s (from undone rewind %s, %s) -> run: tawl agents rewind %s --to snap:%s --code\n",
			sanitizeForTerminal(r.PreUndoSnapshotID), sanitizeForTerminal(r.ID),
			formatRelativeTime(r.UndoneAt, now), sanitizeForTerminal(resp.AgentID),
			sanitizeForTerminal(r.PreUndoSnapshotID))
	} else if resp.LatestUndone != nil && strings.TrimSpace(resp.LatestUndone.ToSessionID) != "" {
		r := resp.LatestUndone
		if r.TargetTurn > 0 {
			fmt.Fprintf(w, "  Redo available: undone conversation rewind %s (session %s, %s) -> run: tawl agents rewind %s --to turn:%d --conversation\n",
				sanitizeForTerminal(r.ID), sanitizeForTerminal(r.ToSessionID),
				formatRelativeTime(r.UndoneAt, now), sanitizeForTerminal(resp.AgentID), r.TargetTurn)
		} else {
			fmt.Fprintf(w, "  Redo available: undone conversation rewind %s (session %s, %s)\n",
				sanitizeForTerminal(r.ID), sanitizeForTerminal(r.ToSessionID),
				formatRelativeTime(r.UndoneAt, now))
		}
	}
	if len(resp.Points) == 0 {
		fmt.Fprintln(w, "  (no completed turns recorded yet)")
		return
	}
	fmt.Fprintf(w, "  %-8s %-12s %-10s %s\n", "TURN", "SNAPSHOT", "WHEN", "PROMPT")
	for _, pt := range resp.Points {
		snapBadge := "none"
		if pt.SnapshotID != "" {
			if pt.SnapshotVerified {
				snapBadge = "verified"
			} else {
				snapBadge = "unverified"
			}
		}
		when := formatRelativeTime(pt.CreatedAt, now)
		fmt.Fprintf(w, "  %-8s %-12s %-10s %s\n",
			fmt.Sprintf("turn:%d", pt.TurnNumber),
			snapBadge,
			when,
			sanitizeForTerminal(pt.PromptPreview),
		)
	}
}

func writeAgentRewindResult(w io.Writer, res orchestrator.RewindResult) {
	if res.Undone {
		fmt.Fprintf(w, "Undid rewind %s on %s (mode=%s)\n",
			sanitizeForTerminal(res.Checkpoint.ID),
			sanitizeForTerminal(res.AgentID),
			sanitizeForTerminal(res.Checkpoint.Mode))
	} else {
		fmt.Fprintf(w, "Rewound %s (mode=%s, checkpoint=%s",
			sanitizeForTerminal(res.AgentID),
			sanitizeForTerminal(res.Checkpoint.Mode),
			sanitizeForTerminal(res.Checkpoint.ID))
		if res.Checkpoint.TargetTurn > 0 {
			fmt.Fprintf(w, ", target=turn:%d", res.Checkpoint.TargetTurn)
		}
		fmt.Fprintln(w, ")")
	}
	if res.RestoredSnapshotID != "" {
		fmt.Fprintf(w, "  Restored snapshot: %s\n", sanitizeForTerminal(res.RestoredSnapshotID))
	}
	if res.PreUndoSnapshotID != "" {
		fmt.Fprintf(w, "  Pre-undo snapshot: %s (redo via: tawl agents rewind %s --to snap:%s --code)\n",
			sanitizeForTerminal(res.PreUndoSnapshotID), sanitizeForTerminal(res.AgentID), sanitizeForTerminal(res.PreUndoSnapshotID))
	} else if res.Undone && strings.TrimSpace(res.Checkpoint.ToSessionID) != "" {
		if res.Checkpoint.TargetTurn > 0 {
			fmt.Fprintf(w, "  Pre-undo session:  %s (redo via: tawl agents rewind %s --to turn:%d --conversation)\n",
				sanitizeForTerminal(res.Checkpoint.ToSessionID), sanitizeForTerminal(res.AgentID), res.Checkpoint.TargetTurn)
		} else {
			fmt.Fprintf(w, "  Pre-undo session:  %s\n", sanitizeForTerminal(res.Checkpoint.ToSessionID))
		}
	}
	if res.RestoredSessionID != "" {
		fmt.Fprintf(w, "  Active session:    %s\n", sanitizeForTerminal(res.RestoredSessionID))
	}
	if res.RecycledSandboxID != "" {
		fmt.Fprintf(w, "  Recycled sandbox:  %s (next wake will rehydrate from restored snapshot)\n", sanitizeForTerminal(res.RecycledSandboxID))
	}
	if res.WorkLostRecorded {
		fmt.Fprintln(w, "  WARNING: work_lost=true recorded (--discard-unsnapshotted)")
	}
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "  WARNING: %s\n", sanitizeForTerminal(warn))
	}
}
