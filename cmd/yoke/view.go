package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/engine"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/viewprofile"
)

type viewProfileListItem struct {
	Name        string                  `json:"name"`
	Source      string                  `json:"source"`
	Hash        string                  `json:"hash"`
	FullHash    string                  `json:"full_hash,omitempty"`
	Path        string                  `json:"path,omitempty"`
	Layout      string                  `json:"layout"`
	PaneCount   int                     `json:"pane_count"`
	Description string                  `json:"description,omitempty"`
	Profile     viewprofile.ViewProfile `json:"profile"`
}

func writeViewProfilesTable(w io.Writer, profiles []viewprofile.IndexedProfile) {
	fmt.Fprintf(w, "%-16s %-8s %-14s %-16s %-6s %s\n", "NAME", "SOURCE", "HASH", "LAYOUT", "PANES", "DESCRIPTION")
	for _, p := range profiles {
		fmt.Fprintf(w, "%-16s %-8s %-14s %-16s %-6d %s\n",
			p.Name, p.Source, p.Hash, p.Profile.Layout, len(p.Profile.Panes), p.Profile.Metadata.Description)
	}
}

func writeViewProfileInspectYAML(w io.Writer, p viewprofile.IndexedProfile) {
	fmt.Fprintf(w, "# Name:   %s\n", p.Name)
	fmt.Fprintf(w, "# Source: %s", p.Source)
	if p.Path != "" {
		fmt.Fprintf(w, " (%s)", p.Path)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "# Hash:   %s\n", p.Hash)
	raw := strings.TrimRight(p.RawYAML(), "\n")
	if raw != "" {
		fmt.Fprintln(w, raw)
	}
}

func writeRenderPlanText(w io.Writer, plan viewprofile.RenderPlan) {
	fmt.Fprintf(w, "Profile:  %s (source=%s hash=%s)\n", plan.ProfileName, plan.ProfileSource, plan.ProfileHash)
	fmt.Fprintf(w, "Target:   %s (kind=%s canonical=%s agentless=%v)\n",
		plan.Target.Ref, plan.Target.Kind, plan.Target.CanonicalRef, plan.Target.Agentless)
	if plan.Target.AgentID != "" {
		fmt.Fprintf(w, "Agent:    %s (%s)\n", plan.Target.AgentID, plan.Target.AgentName)
	}
	if plan.Target.SessionID != "" {
		fmt.Fprintf(w, "Session:  %s\n", plan.Target.SessionID)
	}
	if plan.Target.Tag != "" {
		fmt.Fprintf(w, "Tag:      %s\n", plan.Target.Tag)
	}
	fmt.Fprintf(w, "WorkDir:  %s\n", plan.Target.WorkDir)
	fmt.Fprintf(w, "Tmux:     session=%s window=%s layout=%s\n", plan.SessionName, plan.WindowName, plan.Layout)
	fmt.Fprintf(w, "Panes (%d active / %d declared):\n", len(plan.ActivePanes()), len(plan.Panes))
	for _, pane := range plan.Panes {
		status := ""
		if pane.Skipped {
			status = " [SKIPPED: " + pane.DegradedReason + "]"
		} else if pane.Degraded {
			status = " [DEGRADED: " + pane.DegradedReason + "]"
		}
		focus := ""
		if pane.Focus {
			focus = " *"
		}
		fmt.Fprintf(w, "  - %s%s kind=%s title=%q cwd=%q%s\n", pane.ID, focus, pane.Kind, pane.Title, pane.Cwd, status)
		if !pane.Skipped && len(pane.Argv) > 0 {
			fmt.Fprintf(w, "      argv: %q\n", pane.Argv)
		}
	}
}

func writeTmuxOpenResultText(w io.Writer, res viewprofile.TmuxOpenResult) {
	fmt.Fprintf(w, "Opened tmux session %s window %s (%s) layout=%s\n", res.SessionName, res.WindowName, res.WindowID, res.Layout)
	if res.SocketPath != "" {
		fmt.Fprintf(w, "Socket: %s\n", res.SocketPath)
	}
	for _, p := range res.Panes {
		focus := ""
		if p.Focused {
			focus = " *"
		}
		fmt.Fprintf(w, "  %s%s %-10s %-8s title=%q cwd=%s\n", p.PaneID, focus, p.ID, p.Kind, p.Title, p.Cwd)
	}
}

func writeTasksTable(w io.Writer, tasks []store.Task) {
	fmt.Fprintf(w, "%-20s %-18s %-10s %-20s %s\n", "ID", "AGENT", "STATUS", "CREATED", "PROMPT / OUTCOME")
	if len(tasks) == 0 {
		fmt.Fprintln(w, "(no tasks)")
		return
	}
	for _, tk := range tasks {
		created := tk.CreatedAt
		if len(created) > 19 {
			created = created[:19] + "Z"
		}
		summary := strings.TrimSpace(tk.Outcome)
		if summary == "" {
			summary = strings.TrimSpace(tk.Prompt)
		}
		summary = sanitizeForTerminal(strings.ReplaceAll(summary, "\n", " "))
		if len(summary) > 64 {
			summary = summary[:61] + "..."
		}
		fmt.Fprintf(w, "%-20s %-18s %-10s %-20s %s\n", tk.ID, tk.AgentID, tk.Status, created, summary)
	}
}

func joinSanitizedModels(models []string) string {
	var clean []string
	for _, m := range models {
		if s := strings.TrimSpace(sanitizeForTerminal(m)); s != "" {
			clean = append(clean, s)
		}
	}
	return strings.Join(clean, ", ")
}

func formatCostDisplay(costUSD float64, capacityBilled bool, capacityModels []string, untracked bool, untrackedModels []string) string {
	hasCap := capacityBilled || len(capacityModels) > 0
	hasUntracked := untracked || len(untrackedModels) > 0
	if !hasCap && !hasUntracked {
		return fmt.Sprintf("$%.4f", costUSD)
	}
	var parts []string
	if costUSD > 0 {
		parts = append(parts, fmt.Sprintf("$%.4f", costUSD))
	}
	if hasCap {
		tag := "capacity-billed"
		if costUSD == 0 {
			tag = "capacity-billed ($0)"
		}
		if ml := joinSanitizedModels(capacityModels); ml != "" {
			tag += fmt.Sprintf(" (%s)", ml)
		}
		parts = append(parts, tag)
	}
	if hasUntracked {
		tag := "untracked"
		if ml := joinSanitizedModels(untrackedModels); ml != "" {
			tag += fmt.Sprintf(" (%s)", ml)
		}
		parts = append(parts, tag)
	}
	return strings.Join(parts, " + ")
}

// writeSandboxIsolationText prints the live local runtime isolation state: the
// verified/unverified/advisory state, configured [sandbox] require mode, and the last
// host prerequisite probe.
func writeSandboxIsolationText(w io.Writer, iso *sandbox.IsolationStatus) {
	if iso == nil {
		return
	}
	fmt.Fprintf(w, "Sandbox:         %s (require=%s)\n", sanitizeForTerminal(iso.Summary), sanitizeForTerminal(iso.Require))
	if iso.FailClosed {
		fmt.Fprintf(w, "                 jailed launches are REFUSED fail-closed until the I2 jail verifies\n")
	}
	if iso.Reason != "" {
		fmt.Fprintf(w, "  reason:        %s\n", sanitizeForTerminal(iso.Reason))
	}
	if lp := iso.LastProbe; lp != nil {
		line := fmt.Sprintf("%s at %s", sanitizeForTerminal(lp.Outcome), lp.At.UTC().Format(time.RFC3339))
		if len(lp.Missing) > 0 {
			line += " missing=" + sanitizeForTerminal(strings.Join(lp.Missing, ","))
		}
		fmt.Fprintf(w, "  last probe:    %s (%d probe(s))\n", line, iso.Probes)
		if lp.Detail != "" && lp.Outcome != sandbox.ProbeOutcomeSupported {
			fmt.Fprintf(w, "  probe detail:  %s\n", sanitizeForTerminal(lp.Detail))
		}
	}
	if iso.NextProbeAt != nil {
		fmt.Fprintf(w, "  next probe:    %s\n", iso.NextProbeAt.UTC().Format(time.RFC3339))
	}
}

func writeStatusText(w io.Writer, st sessionmanager.ManagerStatus) {
	fmt.Fprintf(w, "Active sessions: %d\n", st.ActiveSessions)
	fmt.Fprintf(w, "Model slots:     %d/%d (API share %d/%d)\n", st.ModelInFlight, st.ModelLimit, st.APIShareUsed, st.APIModelShare)
	fmt.Fprintf(w, "Tool slots:      %d/%d\n", st.ToolInFlight, st.ToolLimit)
	fmt.Fprintf(w, "Today spend:     %s\n", formatCostDisplay(st.TodaySpendUSD, st.CostCapacityBilled, st.CostCapacityModels, st.CostUntracked, st.CostUntrackedModels))
	if st.LocalIsolation != "" {
		if st.I1AgentCount > 0 {
			fmt.Fprintf(w, "Local isolation: %s (%d active agent(s) at I0/I1)\n", sanitizeForTerminal(st.LocalIsolation), st.I1AgentCount)
		} else {
			fmt.Fprintf(w, "Local isolation: %s\n", sanitizeForTerminal(st.LocalIsolation))
		}
	}
	writeSandboxIsolationText(w, st.SandboxIsolation)
	if len(st.WebURLs) > 0 {
		fmt.Fprintf(w, "Web URLs:        %s\n", strings.Join(st.WebURLs, ", "))
	}
	if len(st.HeldAgents) > 0 {
		fmt.Fprintf(w, "Held agents (%d):\n", len(st.HeldAgents))
		for _, h := range st.HeldAgents {
			label := h.AgentID
			if h.AgentName != "" && h.AgentName != h.AgentID {
				label = fmt.Sprintf("%s (%s)", h.AgentID, sanitizeForTerminal(h.AgentName))
			}
			line := fmt.Sprintf("  agent=%s state=%s", label, h.State)
			if h.ChildPID > 0 {
				line += fmt.Sprintf(" child_pid=%d", h.ChildPID)
			} else if h.WrapperPID > 0 {
				line += fmt.Sprintf(" wrapper_pid=%d", h.WrapperPID)
			}
			if h.HeldAt != "" {
				line += fmt.Sprintf(" held_at=%s", h.HeldAt)
			}
			fmt.Fprintln(w, line)
		}
	}
	if len(st.SandboxDrivers) > 0 {
		fmt.Fprintln(w, "Sandbox drivers:")
		for _, d := range st.SandboxDrivers {
			iso := d.MinIsolation
			if d.MaxIsolation != "" && d.MaxIsolation != d.MinIsolation {
				iso = fmt.Sprintf("%s..%s", d.MinIsolation, d.MaxIsolation)
			}
			line := fmt.Sprintf("  %-16s state=%-11s", d.Name, d.State)
			if iso != "" {
				line += fmt.Sprintf(" isolation=%s", iso)
			}
			if d.Error != "" {
				line += fmt.Sprintf(" error=%s", sanitizeForTerminal(d.Error))
			}
			fmt.Fprintln(w, line)
		}
	}
	if st.Sleep != nil {
		fmt.Fprintln(w, "Sleep:")
		tiers := "none"
		if len(st.Sleep.TiersEnabled) > 0 {
			tiers = strings.Join(st.Sleep.TiersEnabled, ", ")
		}
		fmt.Fprintf(w, "  Tiers enabled: %s\n", sanitizeForTerminal(tiers))
		wp := st.Sleep.WakePaths
		fmt.Fprintf(w, "  Wake paths:    hot_wake=%d warm_wake=%d cold_wake=%d rehydrate_fallback=%d unclean_recovered=%d\n",
			wp.HotWake, wp.WarmWake, wp.ColdWake, wp.RehydrateFallback, wp.UncleanRecovered)
		if len(st.Sleep.Placements) == 0 {
			fmt.Fprintln(w, "  Placements:    none")
		} else {
			fmt.Fprintln(w, "  Placements:")
			for _, pl := range st.Sleep.Placements {
				capStr := "none"
				if pl.HotCapBytes > 0 {
					capStr = formatSleepBytes(pl.HotCapBytes)
				}
				fmt.Fprintf(w, "    %s: hot_count=%d held_memory=%s cap=%s\n",
					sanitizeForTerminal(pl.PlacementKey), pl.HotCount, formatSleepBytes(pl.HotHeldMemoryBytes), capStr)
			}
		}
	}
	if len(st.ReapPendingEnvironments) > 0 {
		fmt.Fprintf(w, "Reap-pending environments (%d):\n", len(st.ReapPendingEnvironments))
		for _, rp := range st.ReapPendingEnvironments {
			line := fmt.Sprintf("  agent=%s", rp.AgentID)
			if rp.AgentState != "" {
				line += fmt.Sprintf(" (%s)", rp.AgentState)
			}
			line += fmt.Sprintf(" env=%s", rp.EnvID)
			if rp.DriverName != "" {
				line += fmt.Sprintf(" driver=%s", rp.DriverName)
			}
			if rp.SandboxID != "" {
				line += fmt.Sprintf(" sandbox=%s", rp.SandboxID)
			}
			if rp.RemoteRef != "" && rp.RemoteRef != rp.SandboxID {
				line += fmt.Sprintf(" ref=%s", rp.RemoteRef)
			}
			if rp.LastError != "" {
				line += fmt.Sprintf(" error=%s", sanitizeForTerminal(rp.LastError))
			}
			fmt.Fprintln(w, line)
		}
	}
	if len(st.RemoteEnvironmentErrors) > 0 {
		fmt.Fprintf(w, "Remote environment errors (%d):\n", len(st.RemoteEnvironmentErrors))
		for _, re := range st.RemoteEnvironmentErrors {
			line := fmt.Sprintf("  agent=%s", re.AgentID)
			if re.AgentState != "" {
				line += fmt.Sprintf(" (%s)", re.AgentState)
			}
			line += fmt.Sprintf(" env=%s", re.EnvID)
			if re.EnvState != "" {
				stateStr := re.EnvState
				if re.EnvState == "degraded" {
					degradedAt := re.DegradedSince
					if degradedAt == "" {
						degradedAt = re.UpdatedAt
					}
					if age := formatAgeDuration(degradedAt, time.Now().UTC()); age != "" {
						stateStr = fmt.Sprintf("degraded (for %s)", age)
					}
				}
				line += fmt.Sprintf(" state=%s", stateStr)
			}
			if re.DriverName != "" {
				line += fmt.Sprintf(" driver=%s", re.DriverName)
			}
			if re.SandboxID != "" {
				line += fmt.Sprintf(" sandbox=%s", re.SandboxID)
			}
			if re.LastError != "" {
				line += fmt.Sprintf(" error=%s", sanitizeForTerminal(re.LastError))
			}
			fmt.Fprintln(w, line)
		}
	}
	if st.WorkLostCount > 0 || len(st.WorkLostNotices) > 0 {
		cnt := st.WorkLostCount
		if cnt == 0 {
			cnt = len(st.WorkLostNotices)
		}
		fmt.Fprintf(w, "Work-lost notices (%d):\n", cnt)
		for _, n := range st.WorkLostNotices {
			line := fmt.Sprintf("  agent=%s kind=%s", n.AgentID, n.Kind)
			if n.SandboxID != "" {
				line += fmt.Sprintf(" sandbox=%s", n.SandboxID)
			}
			if n.Error != "" {
				line += fmt.Sprintf(" error=%s", sanitizeForTerminal(n.Error))
			}
			if n.CreatedAt != "" {
				line += fmt.Sprintf(" at=%s", n.CreatedAt)
			}
			fmt.Fprintln(w, line)
		}
	}
}

func writeResolvedRefText(w io.Writer, res store.ResolvedRef) {
	fmt.Fprintf(w, "Ref:       %s\n", sanitizeForTerminal(res.Ref))
	fmt.Fprintf(w, "Canonical: %s\n", sanitizeForTerminal(res.Canonical))
	fmt.Fprintf(w, "Kind:      %s\n", sanitizeForTerminal(res.Kind))
	fmt.Fprintf(w, "ID:        %s\n", sanitizeForTerminal(res.ID))
	if res.Agent != nil {
		fmt.Fprintf(w, "Agent:     %s (%s) state=%s harness=%s\n", sanitizeForTerminal(res.Agent.ID), sanitizeForTerminal(res.Agent.Name), res.Agent.State, sanitizeForTerminal(res.Agent.Harness))
	}
	if res.Workspace != nil {
		fmt.Fprintf(w, "Workspace: %s (%s) root=%s\n", sanitizeForTerminal(res.Workspace.ID), sanitizeForTerminal(res.Workspace.Name), sanitizeForTerminal(res.Workspace.RootPath))
	}
	if res.Tag != nil {
		fmt.Fprintf(w, "Tag:       %s (%d agents)\n", sanitizeForTerminal(res.Tag.Name), len(res.Agents))
	}
	if res.Session != nil {
		fmt.Fprintf(w, "Session:   %s (%s) status=%s cwd=%s\n", sanitizeForTerminal(res.Session.ID), sanitizeForTerminal(res.Session.Title), res.Session.ActiveStatus, sanitizeForTerminal(res.Session.Cwd))
	}
	for _, a := range res.Agents {
		fmt.Fprintf(w, "  - %s [%s] %s\n", sanitizeForTerminal(a.ID), a.State, sanitizeForTerminal(a.Name))
	}
}

func splitPositionalAndFlags(args []string, boolFlags map[string]bool) (pos []string, flagArgs []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			if !boolFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return pos, flagArgs
}

func cmdView(args []string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	return runViewCommand(context.Background(), cfg, args, os.Stdout, nil, "")
}

func runViewCommand(ctx context.Context, cfg config.Config, args []string, out io.Writer, clientOverride *api.Client, yokeBinOverride string) error {
	if len(args) == 0 || args[0] == "ls" || args[0] == "list" || args[0] == "profiles" {
		fs := flag.NewFlagSet("view ls", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		format := fs.String("format", "table", "Output format: table|json")
		asJSON := fs.Bool("json", false, "Output JSON (alias for --format json)")
		dir := fs.String("dir", "", "Override ViewProfiles directory")
		parseArgs := args
		if len(args) > 0 && (args[0] == "ls" || args[0] == "list" || args[0] == "profiles") {
			parseArgs = args[1:]
		}
		if err := fs.Parse(parseArgs); err != nil {
			return err
		}
		overrideDir := cfg.ViewProfilesDir
		if strings.TrimSpace(*dir) != "" {
			overrideDir = strings.TrimSpace(*dir)
		}
		idx, err := viewprofile.NewIndex(overrideDir)
		if err != nil {
			return err
		}
		profiles := idx.List()
		outFmt := strings.ToLower(strings.TrimSpace(*format))
		if *asJSON {
			outFmt = "json"
		}
		switch outFmt {
		case "json":
			items := make([]viewProfileListItem, len(profiles))
			for i, p := range profiles {
				items[i] = viewProfileListItem{
					Name:        p.Name,
					Source:      p.Source,
					Hash:        p.Hash,
					FullHash:    p.FullHash,
					Path:        p.Path,
					Layout:      p.Profile.Layout,
					PaneCount:   len(p.Profile.Panes),
					Description: p.Profile.Metadata.Description,
					Profile:     p.Profile,
				}
			}
			b, _ := json.MarshalIndent(items, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		case "table", "":
			writeViewProfilesTable(out, profiles)
			return nil
		default:
			return fmt.Errorf("unknown format %q (expected table|json)", *format)
		}
	}

	switch args[0] {
	case "inspect", "get", "show":
		fs := flag.NewFlagSet("view inspect", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		format := fs.String("format", "yaml", "Output format: yaml|json")
		asJSON := fs.Bool("json", false, "Output JSON (alias for --format json)")
		dir := fs.String("dir", "", "Override ViewProfiles directory")
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"json": true})
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return fmt.Errorf("usage: yoke view inspect <profile> [--format yaml|json] [--dir PATH]")
		}
		overrideDir := cfg.ViewProfilesDir
		if strings.TrimSpace(*dir) != "" {
			overrideDir = strings.TrimSpace(*dir)
		}
		idx, err := viewprofile.NewIndex(overrideDir)
		if err != nil {
			return err
		}
		entry, err := idx.Resolve(pos[0])
		if err != nil {
			return err
		}
		outFmt := strings.ToLower(strings.TrimSpace(*format))
		if *asJSON {
			outFmt = "json"
		}
		switch outFmt {
		case "json":
			b, _ := json.MarshalIndent(entry, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		case "yaml", "":
			writeViewProfileInspectYAML(out, entry)
			return nil
		default:
			return fmt.Errorf("unknown format %q (expected yaml|json)", *format)
		}

	case "open":
		return runViewOpen(ctx, cfg, args[1:], out, clientOverride, yokeBinOverride)

	case "read":
		return runViewRead(ctx, cfg, args[1:], out, clientOverride)

	case "shell-exec":
		return runViewShellExec(args[1:])

	default:
		return fmt.Errorf("unknown view subcommand %q (expected ls|profiles|inspect|open|read)", args[0])
	}
}

func runViewOpen(ctx context.Context, cfg config.Config, args []string, out io.Writer, clientOverride *api.Client, yokeBinOverride string) error {
	fs := flag.NewFlagSet("view open", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tmuxSocket := fs.String("tmux-socket", "", "Target tmux socket path (-S)")
	sessionName := fs.String("session", "", "Target tmux session name")
	dryRun := fs.Bool("dry-run", false, "Print resolved render plan without launching tmux")
	agentMode := fs.String("agent", "", "Agent mode (pass \"none\" for agentless layout)")
	serverFlag := fs.String("server", "", "Remote C5 server base URL")
	socketFlag := fs.String("socket", "", "Local C5 API Unix socket path")
	dir := fs.String("dir", "", "Override ViewProfiles directory")
	attach := fs.Bool("attach", false, "Attach or switch tmux client to opened session")
	format := fs.String("format", "table", "Output format: table|json")
	asJSON := fs.Bool("json", false, "Output JSON (alias for --format json)")

	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"dry-run": true,
		"attach":  true,
		"json":    true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) < 1 {
		return fmt.Errorf("usage: yoke view open <profile> <ref> [--tmux-socket <path>] [--session <name>] [--dry-run] [--agent none] [--server <url>]")
	}

	profileName := strings.TrimSpace(pos[0])
	ref := ""
	if len(pos) >= 2 {
		ref = strings.TrimSpace(pos[1])
	}
	if ref == "" && strings.EqualFold(strings.TrimSpace(*agentMode), "none") {
		ref = "none"
	}
	if ref == "" {
		return fmt.Errorf("usage: yoke view open <profile> <ref> [--tmux-socket <path>] [--session <name>] [--dry-run] [--agent none] [--server <url>]")
	}

	overrideDir := cfg.ViewProfilesDir
	if strings.TrimSpace(*dir) != "" {
		overrideDir = strings.TrimSpace(*dir)
	}
	idx, err := viewprofile.NewIndex(overrideDir)
	if err != nil {
		return err
	}
	entry, err := idx.Resolve(profileName)
	if err != nil {
		return err
	}

	serverURL := cfg.Server
	if strings.TrimSpace(*serverFlag) != "" {
		serverURL = strings.TrimSpace(*serverFlag)
	}
	socketPath := strings.TrimSpace(*socketFlag)

	var reader viewprofile.C5Reader
	if clientOverride != nil {
		reader = clientOverride
	} else if !strings.EqualFold(ref, "none") {
		cli, cerr := newViewC5Client(ctx, cfg, serverURL, socketPath, strings.HasPrefix(ref, "ws:"))
		if cerr != nil {
			return cerr
		}
		if cli != nil {
			reader = cli
		}
	}

	effectiveSock := socketPath
	if serverURL == "" && effectiveSock == "" && os.Getenv("YOKE_SOCKET") != "" {
		effectiveSock = cfg.SocketPath
	}

	target, err := viewprofile.ResolveTarget(ctx, reader, ref, viewprofile.ResolveOptions{
		AgentMode:  *agentMode,
		ServerURL:  serverURL,
		SocketPath: effectiveSock,
	})
	if err != nil {
		return err
	}

	yokeBin := yokeBinOverride
	if yokeBin == "" {
		yokeBin = resolveYokeBinary()
	}

	plan, err := viewprofile.Render(entry, target, viewprofile.RenderOptions{
		YokeBin:     yokeBin,
		SessionName: *sessionName,
		ServerURL:   serverURL,
		SocketPath:  effectiveSock,
	})
	if err != nil {
		return err
	}

	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if *asJSON {
		outFmt = "json"
	}
	if outFmt != "table" && outFmt != "json" && outFmt != "" {
		return fmt.Errorf("unknown format %q (expected table|json)", *format)
	}

	if *dryRun {
		if outFmt == "json" {
			b, _ := json.MarshalIndent(plan, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeRenderPlanText(out, plan)
		return nil
	}

	renderer := viewprofile.TmuxRenderer{
		SocketPath: strings.TrimSpace(*tmuxSocket),
		Attach:     *attach,
	}
	res, err := renderer.Open(ctx, plan)
	if err != nil {
		return err
	}
	if outFmt == "json" {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(out, string(b))
		return nil
	}
	writeTmuxOpenResultText(out, res)
	return nil
}

func runViewRead(ctx context.Context, cfg config.Config, args []string, out io.Writer, clientOverride *api.Client) error {
	fs := flag.NewFlagSet("view read", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	agentID := fs.String("agent", "", "Target agent ID")
	sessionID := fs.String("session", "", "Target session ID")
	tag := fs.String("tag", "", "Filter tag")
	ref := fs.String("ref", "", "Target C5 ref")
	intervalStr := fs.String("interval", "", "Poll/refresh interval (e.g. 2s)")
	once := fs.Bool("once", false, "Render once and exit")
	depth := fs.Int("depth", 4, "Max depth for agents.tree")
	tail := fs.Int("tail", 20, "Tail messages for sessions.inspect")
	limit := fs.Int("limit", 25, "Limit for tasks.list")
	format := fs.String("format", "table", "Output format: table|json")
	asJSON := fs.Bool("json", false, "Output JSON (alias for --format json)")
	serverFlag := fs.String("server", "", "Remote C5 server base URL")
	socketFlag := fs.String("socket", "", "Local C5 API Unix socket path")

	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"once": true,
		"json": true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return fmt.Errorf("usage: yoke view read <view> [--agent ID] [--session ID] [--tag TAG] [--ref REF] [--interval 2s] [--once] [--format table|json]")
	}
	view := strings.ToLower(strings.TrimSpace(pos[0]))
	switch view {
	case viewprofile.ViewAgentsInspect,
		viewprofile.ViewAgentsTree,
		viewprofile.ViewAgentsList,
		viewprofile.ViewSessionsInspect,
		viewprofile.ViewSessionsEvents,
		viewprofile.ViewTasksList,
		viewprofile.ViewStatus,
		viewprofile.ViewResolve:
	default:
		return fmt.Errorf("unsupported read-only C5 view %q", view)
	}

	var interval time.Duration
	if s := strings.TrimSpace(*intervalStr); s != "" && s != "0" && s != "0s" {
		d, err := time.ParseDuration(s)
		if err != nil || d < 250*time.Millisecond {
			return fmt.Errorf("invalid --interval %q (expected duration >= 250ms)", s)
		}
		interval = d
	}

	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if *asJSON {
		outFmt = "json"
	}
	if outFmt != "table" && outFmt != "json" && outFmt != "" {
		return fmt.Errorf("unknown format %q (expected table|json)", *format)
	}

	serverURL := cfg.Server
	if strings.TrimSpace(*serverFlag) != "" {
		serverURL = strings.TrimSpace(*serverFlag)
	}
	socketPath := strings.TrimSpace(*socketFlag)

	cli := clientOverride
	if cli == nil {
		var cerr error
		cli, cerr = newViewC5Client(ctx, cfg, serverURL, socketPath, false)
		if cerr != nil {
			return cerr
		}
	}

	runCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if view == viewprofile.ViewSessionsEvents {
		return streamSessionEventsRead(runCtx, cli, strings.TrimSpace(*sessionID), *tail, *once, outFmt == "json", out)
	}

	renderOnce := func() error {
		return renderSingleC5View(runCtx, cli, view, strings.TrimSpace(*agentID), strings.TrimSpace(*sessionID), strings.TrimSpace(*tag), strings.TrimSpace(*ref), *depth, *tail, *limit, outFmt == "json", out)
	}

	if *once || interval == 0 {
		return renderOnce()
	}

	isTTY := false
	if f, ok := out.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		isTTY = true
	}

	draw := func() {
		if isTTY {
			_, _ = io.WriteString(out, "\x1b[H\x1b[2J")
		}
		_, _ = fmt.Fprintf(out, "[yoke view %s | every %s | %s]\n", view, interval, time.Now().UTC().Format("15:04:05Z"))
		if err := renderOnce(); err != nil {
			_, _ = fmt.Fprintf(out, "error: %v\n", err)
		}
	}

	draw()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-runCtx.Done():
			return nil
		case <-ticker.C:
			draw()
		}
	}
}

func renderSingleC5View(ctx context.Context, cli *api.Client, view, agentID, sessionID, tag, ref string, depth, tail, limit int, asJSON bool, out io.Writer) error {
	switch view {
	case viewprofile.ViewAgentsInspect:
		if agentID == "" {
			return fmt.Errorf("agents.inspect requires --agent <id>")
		}
		detail, err := cli.GetAgent(ctx, agentID)
		if err != nil {
			return err
		}
		if asJSON {
			b, _ := json.MarshalIndent(detail, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeAgentInspect(out, detail)
		return nil

	case viewprofile.ViewAgentsTree:
		if agentID == "" {
			return fmt.Errorf("agents.tree requires --agent <id>")
		}
		tree, err := cli.GetAgentTree(ctx, agentID, depth)
		if err != nil {
			return err
		}
		if asJSON {
			b, _ := json.MarshalIndent(tree, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeAgentTree(out, tree, "", true, true)
		return nil

	case viewprofile.ViewAgentsList:
		agents, err := cli.ListAgents(ctx, store.AgentFilter{Tag: tag})
		if err != nil {
			return err
		}
		if asJSON {
			b, _ := json.MarshalIndent(agents, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeAgentsTable(out, agents)
		return nil

	case viewprofile.ViewSessionsInspect:
		if sessionID == "" {
			return fmt.Errorf("sessions.inspect requires --session <id>")
		}
		resp, err := cli.InspectSession(ctx, sessionID, tail)
		if err != nil {
			return err
		}
		if asJSON {
			b, _ := json.MarshalIndent(resp, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeInspectText(out, resp)
		return nil

	case viewprofile.ViewTasksList:
		tasks, err := cli.ListTasks(ctx, store.TaskFilter{
			AgentID: agentID,
			Limit:   limit,
		})
		if err != nil {
			return err
		}
		if asJSON {
			b, _ := json.MarshalIndent(tasks, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeTasksTable(out, tasks)
		return nil

	case viewprofile.ViewStatus:
		st, err := cli.Status(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			b, _ := json.MarshalIndent(st, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeStatusText(out, st)
		return nil

	case viewprofile.ViewResolve:
		if ref == "" {
			return fmt.Errorf("resolve requires --ref <ref>")
		}
		res, err := cli.ResolveRef(ctx, ref)
		if err != nil {
			return err
		}
		if asJSON {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeResolvedRefText(out, res)
		return nil

	default:
		return fmt.Errorf("unsupported read-only C5 view %q", view)
	}
}

func streamSessionEventsRead(ctx context.Context, cli *api.Client, sessionID string, tail int, once, asJSON bool, out io.Writer) error {
	if sessionID == "" {
		return fmt.Errorf("sessions.events requires --session <id>")
	}
	if resp, err := cli.InspectSession(ctx, sessionID, tail); err == nil {
		if asJSON {
			b, _ := json.Marshal(resp.Session)
			fmt.Fprintln(out, string(b))
		} else {
			fmt.Fprintf(out, "[yoke view sessions.events | session=%s | state=%s | cwd=%s]\n",
				sanitizeForTerminal(resp.Session.ID), sanitizeForTerminal(resp.Derived.UIState), sanitizeForTerminal(resp.Session.Cwd))
		}
	} else {
		return err
	}
	if once {
		return nil
	}
	for {
		err := cli.StreamEvents(ctx, sessionID, func(ev engine.Event) {
			if asJSON {
				b, _ := json.Marshal(ev)
				fmt.Fprintln(out, string(b))
				return
			}
			ts := time.Now().UTC().Format("15:04:05Z")
			switch ev.Type {
			case engine.EventTextDelta:
				fmt.Fprint(out, sanitizeForTerminal(ev.Text))
			case engine.EventToolStart:
				fmt.Fprintf(out, "\n[%s] tool.start %s\n", ts, sanitizeForTerminal(ev.ToolName))
			case engine.EventToolEnd:
				fmt.Fprintf(out, "[%s] tool.end %s (err=%v)\n", ts, sanitizeForTerminal(ev.ToolName), ev.IsError)
			case engine.EventRunEnd:
				fmt.Fprintf(out, "\n[%s] run.end cost=$%.4f\n", ts, ev.CostUSD)
			case engine.EventError:
				fmt.Fprintf(out, "\n[%s] error: %s\n", ts, sanitizeForTerminal(ev.Text))
			default:
				fmt.Fprintf(out, "[%s] %s %s\n", ts, sanitizeForTerminal(string(ev.Type)), sanitizeForTerminal(strings.TrimSpace(ev.Text)))
			}
		})
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			fmt.Fprintf(out, "[events reconnect: %s]\n", sanitizeForTerminal(err.Error()))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}

func runViewShellExec(args []string) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: yoke view shell-exec -- <command> [args...]")
	}
	if err := viewprofile.ValidateStartupCommand(args); err != nil {
		return err
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()

	shellBin := strings.TrimSpace(os.Getenv("SHELL"))
	if shellBin == "" || !filepath.IsAbs(shellBin) {
		shellBin = "/bin/sh"
	}
	if err := syscall.Exec(shellBin, []string{shellBin}, os.Environ()); err != nil {
		sh := exec.Command(shellBin)
		sh.Stdin = os.Stdin
		sh.Stdout = os.Stdout
		sh.Stderr = os.Stderr
		return sh.Run()
	}
	return nil
}

func newViewC5Client(ctx context.Context, cfg config.Config, serverURL, socketPath string, allowLocalFallback bool) (*api.Client, error) {
	if serverURL != "" {
		return newRemoteCLIClient(serverURL, cfg.AuthToken)
	}
	if socketPath != "" {
		return api.NewClient(socketPath), nil
	}
	if os.Getenv("YOKE_SOCKET") != "" {
		cli := api.NewClient(cfg.SocketPath)
		pCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		_, err := cli.Status(pCtx)
		cancel()
		if err == nil {
			return cli, nil
		}
	}
	if allowLocalFallback {
		// Check if local daemon socket already exists without forcing daemon boot for local ws:<path>.
		if _, err := os.Stat(cfg.SocketPath); err == nil {
			cli := api.NewClient(cfg.SocketPath)
			pCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			_, perr := cli.Status(pCtx)
			cancel()
			if perr == nil {
				return cli, nil
			}
		}
		return nil, nil
	}
	return newClient(ctx, cfg)
}

func resolveYokeBinary() string {
	exe, err := os.Executable()
	if err != nil {
		return "yoke"
	}
	base := filepath.Base(exe)
	if strings.HasSuffix(base, ".test") {
		return "yoke"
	}
	return exe
}
