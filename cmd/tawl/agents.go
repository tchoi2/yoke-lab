package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func parsePositionalAndFlags(fs *flag.FlagSet, args []string) (string, error) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id := args[0]
		if err := fs.Parse(args[1:]); err != nil {
			return "", err
		}
		return id, nil
	}
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() > 0 {
		return fs.Arg(0), nil
	}
	return "", nil
}

func writeAgentsTable(w io.Writer, agents []store.Agent) {
	fmt.Fprintf(w, "%-22s %-9s %-11s %-10s %-10s %-11s %-10s %s\n", "ID", "ORIGIN", "SOURCE", "KIND", "STATE", "HARNESS", "COST", "NAME")
	for _, a := range agents {
		origin := a.Origin
		if origin == "" {
			origin = store.AgentOriginManaged
		}
		source := a.StateSource
		if source == "" {
			source = store.StateSourceSupervised
		}
		fmt.Fprintf(w, "%-22s %-9s %-11s %-10s %-10s %-11s $%-9.4f %s\n", a.ID, origin, source, a.Kind, a.State, a.Harness, a.TotalCostUSD, a.Name)
	}
}

func writeAgentTree(w io.Writer, node *store.AgentTreeNode, prefix string, isLast bool, isRoot bool) {
	if node == nil {
		return
	}
	connector := ""
	nextPrefix := prefix
	if !isRoot {
		if isLast {
			connector = "└── "
			nextPrefix += "    "
		} else {
			connector = "├── "
			nextPrefix += "│   "
		}
	}
	label := fmt.Sprintf("%s [%s]", node.Agent.ID, node.Agent.State)
	if node.Agent.Name != "" && node.Agent.Name != node.Agent.ID {
		label += " " + node.Agent.Name
	}
	if len(node.Tags) > 0 {
		tags := make([]string, len(node.Tags))
		for i, tg := range node.Tags {
			tags[i] = "#" + tg
		}
		label += " (" + strings.Join(tags, " ") + ")"
	}
	fmt.Fprintf(w, "%s%s%s\n", prefix, connector, label)
	for i, child := range node.Children {
		writeAgentTree(w, child, nextPrefix, i == len(node.Children)-1, false)
	}
}

func writeAgentInspect(w io.Writer, d store.AgentDetail) {
	origin := d.Agent.Origin
	if origin == "" {
		origin = store.AgentOriginManaged
	}
	source := d.Agent.StateSource
	if source == "" {
		source = store.StateSourceSupervised
	}
	fmt.Fprintf(w, "Agent:   %s (%s)\n", d.Agent.ID, d.Agent.Name)
	fmt.Fprintf(w, "State:   %s  Origin: %s  Source: %s  Kind: %s  Harness: %s  Cost: $%.4f\n",
		d.Agent.State, origin, source, d.Agent.Kind, d.Agent.Harness, d.Agent.TotalCostUSD)
	if d.Agent.Charter != "" && d.Agent.Charter != d.Agent.Name {
		fmt.Fprintf(w, "Charter: %s\n", d.Agent.Charter)
	}
	if d.Agent.ActiveSessionID != "" {
		fmt.Fprintf(w, "Session: %s\n", d.Agent.ActiveSessionID)
	}
	if d.Agent.Blocked {
		fmt.Fprintf(w, "Blocked: %s", d.Agent.BlockedKind)
		if d.Agent.BlockedAt != "" {
			fmt.Fprintf(w, " (since %s)", d.Agent.BlockedAt)
		}
		fmt.Fprintln(w)
	}
	if d.Process != nil {
		status := "active"
		if d.Process.EndedAt != "" {
			status = "ended=" + d.Process.EndedAt
		}
		fmt.Fprintf(w, "Process: %s harness=%s host=%s pid=%d tmux=%s native_session=%s last_seen=%s (%s)\n",
			d.Process.ID, d.Process.Harness, d.Process.Host, d.Process.PID, d.Process.TmuxTarget, d.Process.NativeSessionID, d.Process.LastSeenAt, status)
	}
	if d.Mount != nil {
		fmt.Fprintf(w, "Mount:   ws=%s env=%s isolation=%s mode=%s\n", d.Mount.WorkspaceID, d.Mount.EnvironmentID, d.Mount.IsolationLevel, d.Mount.AccessMode)
	}
	if d.Environment != nil {
		env := d.Environment
		stateLabel := env.State
		switch env.State {
		case "degraded":
			stateLabel = "degraded [WARNING]"
		case "reap_pending":
			stateLabel = "reap_pending [WARNING: awaiting sandbox teardown]"
		case "error":
			stateLabel = "error [ERROR]"
		}
		fmt.Fprintf(w, "Env:     %s kind=%s state=%s\n", env.ID, env.Kind, stateLabel)
		isRemote := env.Kind == store.EnvKindRemoteSandbox || env.DriverName != "" || env.SandboxID != "" || env.RemoteRef != "" || env.LastSnapshotID != ""
		if isRemote {
			if env.DriverName != "" {
				fmt.Fprintf(w, "  Driver:        %s\n", env.DriverName)
			}
			if env.SandboxID != "" {
				fmt.Fprintf(w, "  Sandbox:       %s\n", env.SandboxID)
			}
			if env.RemoteRef != "" {
				fmt.Fprintf(w, "  Remote ref:    %s\n", env.RemoteRef)
			}
			if env.WorkspaceID != "" {
				fmt.Fprintf(w, "  Workspace:     %s\n", env.WorkspaceID)
			}
			lastSnap := env.LastSnapshotID
			if lastSnap == "" {
				lastSnap = "(none)"
			}
			fmt.Fprintf(w, "  Last snapshot: %s\n", lastSnap)
			if env.EgressProfile != "" {
				fmt.Fprintf(w, "  Egress:        %s\n", env.EgressProfile)
			}
			if env.RepoRef != "" {
				fmt.Fprintf(w, "  Repo ref:      %s\n", env.RepoRef)
			}
		}
		if env.LastError != "" {
			fmt.Fprintf(w, "  Last error:    %s\n", env.LastError)
		}
	}
	if d.WorkLost {
		if d.WorkLostSummary != "" {
			fmt.Fprintf(w, "WARNING: work_lost=true (%s)\n", d.WorkLostSummary)
		} else {
			fmt.Fprintln(w, "WARNING: work_lost=true (unsnapshotted remote work may have been lost)")
		}
	}
	if len(d.Tags) > 0 {
		names := make([]string, len(d.Tags))
		for i, tg := range d.Tags {
			names[i] = tg.Name
		}
		fmt.Fprintf(w, "Tags:    %s\n", strings.Join(names, ", "))
	}
	if len(d.Edges) > 0 {
		fmt.Fprintln(w, "Edges:")
		for _, e := range d.Edges {
			if e.ValidTo != "" {
				fmt.Fprintf(w, "  %s --[%s]--> %s (closed %s)\n", e.FromAgentID, e.EdgeType, e.ToAgentID, e.ValidTo)
			} else {
				fmt.Fprintf(w, "  %s --[%s]--> %s\n", e.FromAgentID, e.EdgeType, e.ToAgentID)
			}
		}
	}
	if len(d.ExternalLinks) > 0 {
		fmt.Fprintln(w, "Links:")
		for _, l := range d.ExternalLinks {
			fmt.Fprintf(w, "  [%s] %s/%s %s (%s) %s\n", l.ID, l.Provider, l.EntityType, l.ExternalID, l.Relation, l.URL)
		}
	}
	if len(d.Tasks) > 0 {
		fmt.Fprintf(w, "Recent Tasks (%d):\n", len(d.Tasks))
		for _, t := range d.Tasks {
			fmt.Fprintf(w, "  %s [%s] %s\n", t.ID, t.Status, t.CreatedAt)
		}
	}
}

func writeAgentSpawn(w io.Writer, resp api.SpawnManagedAgentResponse) {
	if resp.Agent.Name != "" && resp.Agent.Name != resp.Agent.ID {
		fmt.Fprintf(w, "Spawned agent %s (%s)\n", resp.Agent.ID, resp.Agent.Name)
	} else {
		fmt.Fprintf(w, "Spawned agent %s\n", resp.Agent.ID)
	}
	fmt.Fprintf(w, "State:     %s  Harness: %s", resp.Agent.State, resp.Agent.Harness)
	if resp.SpecPin != "" {
		fmt.Fprintf(w, "  Spec: %s", resp.SpecPin)
	}
	fmt.Fprintln(w)
	iso := ""
	if resp.Mount != nil {
		iso = resp.Mount.IsolationLevel
	}
	driver := ""
	egress := ""
	repoRef := ""
	wsID := ""
	if resp.Environment != nil {
		driver = resp.Environment.DriverName
		egress = resp.Environment.EgressProfile
		repoRef = resp.Environment.RepoRef
		wsID = resp.Environment.WorkspaceID
	}
	if driver != "" || iso != "" {
		fmt.Fprintf(w, "Placement:")
		if driver != "" {
			fmt.Fprintf(w, " driver=%s", driver)
		}
		if iso != "" {
			fmt.Fprintf(w, " isolation=%s", iso)
		}
		if egress != "" {
			fmt.Fprintf(w, " egress=%s", egress)
		}
		if repoRef != "" {
			fmt.Fprintf(w, " repo_ref=%s", repoRef)
		}
		if wsID != "" {
			fmt.Fprintf(w, " workspace=%s", wsID)
		}
		fmt.Fprintln(w)
	}
	if resp.FoundingTaskID != "" {
		fmt.Fprintf(w, "Task:      %s\n", resp.FoundingTaskID)
	}
	for _, warn := range resp.CompiledPolicy.Warnings {
		fmt.Fprintf(w, "Warning:   %s\n", warn)
	}
}

func writeAgentDiff(w io.Writer, rep workspace.DiffReport) {
	fmt.Fprintf(w, "Workspace: %s  Base: %s  Candidate: %s  Blocked: %v\n",
		rep.WorkspaceID, rep.BaseSnapshotID, rep.CandidateSnapshotID, rep.Blocked)
	if len(rep.Changes) == 0 {
		fmt.Fprintln(w, "  (no changes)")
	} else {
		for _, ch := range rep.Changes {
			switch ch.Action {
			case "add":
				fmt.Fprintf(w, "  A  %s\n", ch.Path)
			case "modify":
				fmt.Fprintf(w, "  M  %s\n", ch.Path)
			case "delete":
				fmt.Fprintf(w, "  D  %s\n", ch.Path)
			case "rename":
				fmt.Fprintf(w, "  R  %s -> %s\n", ch.OldPath, ch.Path)
			default:
				if ch.Target != "" {
					fmt.Fprintf(w, "  %s  %s -> %s\n", ch.Action, ch.Path, ch.Target)
				} else {
					fmt.Fprintf(w, "  %s  %s\n", ch.Action, ch.Path)
				}
			}
		}
	}
	if len(rep.Violations) > 0 {
		fmt.Fprintf(w, "Violations (%d):\n", len(rep.Violations))
		for _, v := range rep.Violations {
			if v.Detail != "" {
				fmt.Fprintf(w, "  [%s] %s %s (%s)\n", v.Policy, v.Action, v.Path, v.Detail)
			} else {
				fmt.Fprintf(w, "  [%s] %s %s\n", v.Policy, v.Action, v.Path)
			}
		}
	}
	if rep.Error != "" {
		fmt.Fprintf(w, "Error: %s\n", rep.Error)
	}
}

func writeAgentPromote(w io.Writer, res workspace.ExportResult) {
	fmt.Fprintf(w, "Promoted workspace %s\n", res.WorkspaceID)
	if res.TargetRef != "" {
		fmt.Fprintf(w, "Target ref: %s\n", res.TargetRef)
	}
	if res.CommitOID != "" {
		fmt.Fprintf(w, "Commit OID: %s\n", res.CommitOID)
	}
	if res.Format != "" {
		fmt.Fprintf(w, "Format:     %s\n", res.Format)
	}
	fmt.Fprintf(w, "Changes:    %d file(s)\n", len(res.Diff.Changes))
	if res.BundlePath != "" {
		fmt.Fprintf(w, "Bundle:     %s\n", res.BundlePath)
	}
	if res.Patch != "" {
		fmt.Fprintln(w, res.Patch)
	}
}

func formatPromoteError(err error) error {
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || len(apiErr.Violations) == 0 {
		return err
	}
	var b strings.Builder
	b.WriteString(apiErr.Error())
	b.WriteString("\nLayer 4 policy violations:")
	for _, v := range apiErr.Violations {
		fmt.Fprintf(&b, "\n  [%s] %s %s", v.Policy, v.Action, v.Path)
		if v.Detail != "" {
			fmt.Fprintf(&b, " (%s)", v.Detail)
		}
	}
	return errors.New(b.String())
}

func cmdAgents(args []string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()
	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}

	if len(args) == 0 || args[0] == "ls" || args[0] == "list" {
		fs := flag.NewFlagSet("agents ls", flag.ContinueOnError)
		all := fs.Bool("all", false, "Include retired agents")
		state := fs.String("state", "", "Filter by state (idle|active|paused|unknown|retired)")
		tag := fs.String("tag", "", "Filter by tag name")
		origin := fs.String("origin", "", "Filter by origin (managed|external)")
		harness := fs.String("harness", "", "Filter by harness (e.g. tawl|codex|opencode|claude-code)")
		asJSON := fs.Bool("json", false, "Output JSON")
		if len(args) > 0 {
			if err := fs.Parse(args[1:]); err != nil {
				return err
			}
		}
		agents, err := cli.ListAgents(ctx, store.AgentFilter{
			State:          *state,
			Tag:            *tag,
			Origin:         *origin,
			Harness:        *harness,
			IncludeRetired: *all,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(agents, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentsTable(os.Stdout, agents)
		return nil
	}

	switch args[0] {
	case "spawn":
		fs := flag.NewFlagSet("agents spawn", flag.ContinueOnError)
		specRef := fs.String("spec", "", "Agent spec reference (required; or pass as positional argument)")
		id := fs.String("id", "", "Agent ID (UUID generated if empty)")
		name := fs.String("name", "", "Display name")
		kind := fs.String("kind", "", "Agent kind")
		workDir := fs.String("work-dir", ".", "Workspace directory (default .)")
		prompt := fs.String("prompt", "", "Initial founding task prompt")
		harness := fs.String("harness", "", "Harness name (e.g. tawl-native)")
		isolation := fs.String("isolation", "", "Isolation level (I1|I2|I3|I4)")
		driver := fs.String("driver", "", "Remote sandbox driver name from [[sandbox.drivers]]")
		egressProfile := fs.String("egress-profile", "", "Named egress profile for remote sandbox")
		repoRef := fs.String("repo-ref", "", "Git ref to hydrate in remote workspace (default HEAD)")
		parent := fs.String("parent", "", "Parent agent ID")
		budget := fs.Float64("budget", 0, "USD budget cap for spawned agent")
		accessMode := fs.String("access-mode", "", "Workspace access mode (rw|ro)")
		var rwPaths, roPaths, deniedPaths stringSliceFlag
		fs.Var(&rwPaths, "rw-path", "Workspace rw_paths entry (repeatable)")
		fs.Var(&roPaths, "ro-path", "Workspace ro_paths entry (repeatable)")
		fs.Var(&deniedPaths, "denied-path", "Workspace denied_paths entry (repeatable)")
		strictSec := fs.Bool("strict-security", false, "Fail closed on security policy gaps")
		allowAdv := fs.Bool("allow-advisory", false, "Allow advisory-only policy slots")
		asJSON := fs.Bool("json", false, "Output JSON")
		posSpec, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		targetSpec := strings.TrimSpace(*specRef)
		if targetSpec == "" {
			targetSpec = strings.TrimSpace(posSpec)
		}
		if targetSpec == "" {
			return fmt.Errorf("--spec is required (usage: tawl agents spawn --spec <ref> [--name ...] [--work-dir DIR] [--driver NAME] [--isolation I3] [--egress-profile NAME] [--repo-ref REF] [--prompt TEXT] [--json])")
		}
		wd := strings.TrimSpace(*workDir)
		if wd == "" {
			wd = "."
		}
		if absWD, aerr := filepath.Abs(wd); aerr == nil {
			wd = absWD
		}
		resp, err := cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{
			Managed:        true,
			SpecRef:        targetSpec,
			WorkDir:        wd,
			BudgetUSD:      *budget,
			Prompt:         *prompt,
			IsolationLevel: *isolation,
			AccessMode:     *accessMode,
			RWPaths:        rwPaths,
			ROPaths:        roPaths,
			DeniedPaths:    deniedPaths,
			StrictSecurity: *strictSec,
			AllowAdvisory:  *allowAdv,
			Driver:         *driver,
			EgressProfile:  *egressProfile,
			RepoRef:        *repoRef,
			RegisterExternalAgentReq: store.RegisterExternalAgentReq{
				ID:       *id,
				Name:     *name,
				Kind:     *kind,
				Harness:  *harness,
				ParentID: *parent,
			},
		})
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(resp, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentSpawn(os.Stdout, resp)
		return nil

	case "diff":
		fs := flag.NewFlagSet("agents diff", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		agentID, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(agentID) == "" {
			return fmt.Errorf("usage: tawl agents diff <agent-id> [--json]")
		}
		rep, err := cli.DiffAgentWorkspace(ctx, agentID)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentDiff(os.Stdout, rep)
		return nil

	case "promote":
		fs := flag.NewFlagSet("agents promote", flag.ContinueOnError)
		ref := fs.String("ref", "", "Target git ref/branch name (default tawl/<agent-id>)")
		targetRef := fs.String("target-ref", "", "Alias for --ref")
		branch := fs.String("branch", "", "Alias for --ref")
		message := fs.String("message", "", "Commit message")
		shortMsg := fs.String("m", "", "Commit message (short flag)")
		format := fs.String("format", "", "Export format: branch|patch|bundle (default branch)")
		bundlePath := fs.String("bundle-path", "", "Output bundle path when --format bundle")
		authorName := fs.String("author-name", "", "Optional git commit author name")
		authorEmail := fs.String("author-email", "", "Optional git commit author email")
		asJSON := fs.Bool("json", false, "Output JSON")
		agentID, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(agentID) == "" {
			return fmt.Errorf("usage: tawl agents promote <agent-id> [--ref BRANCH] [--message MSG] [--format branch|patch|bundle] [--json]")
		}
		finalRef := strings.TrimSpace(*targetRef)
		if finalRef == "" {
			finalRef = strings.TrimSpace(*ref)
		}
		if finalRef == "" {
			finalRef = strings.TrimSpace(*branch)
		}
		finalMsg := strings.TrimSpace(*message)
		if finalMsg == "" {
			finalMsg = strings.TrimSpace(*shortMsg)
		}
		finalBundle := strings.TrimSpace(*bundlePath)
		if finalBundle != "" && (strings.ContainsRune(finalBundle, filepath.Separator) || strings.ContainsRune(finalBundle, '/')) {
			if absBP, aerr := filepath.Abs(finalBundle); aerr == nil {
				finalBundle = absBP
			}
		}
		res, err := cli.PromoteAgentWorkspace(ctx, agentID, api.PromoteAgentRequest{
			TargetRef:     finalRef,
			Format:        workspace.ExportFormat(strings.TrimSpace(*format)),
			BundlePath:    finalBundle,
			CommitMessage: finalMsg,
			AuthorName:    *authorName,
			AuthorEmail:   *authorEmail,
		})
		if err != nil {
			return formatPromoteError(err)
		}
		if *asJSON {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentPromote(os.Stdout, res)
		return nil

	case "register":
		fs := flag.NewFlagSet("agents register", flag.ContinueOnError)
		id := fs.String("id", "", "Agent ID (UUID generated if empty)")
		name := fs.String("name", "", "Display name")
		harness := fs.String("harness", "", "Harness name (required, e.g. codex|opencode|claude-code)")
		kind := fs.String("kind", "external", "Agent kind (default external)")
		parent := fs.String("parent", "", "Parent agent ID")
		charter := fs.String("charter", "", "Agent charter")
		state := fs.String("state", "", "Initial state (default active)")
		cwd := fs.String("cwd", "", "Working directory")
		worktree := fs.String("worktree", "", "Git worktree path (sets I2 isolation)")
		branch := fs.String("branch", "", "Git worktree branch")
		tmuxTarget := fs.String("tmux", "", "tmux target (e.g. %42)")
		pid := fs.Int("pid", 0, "OS process ID")
		host := fs.String("host", "", "Host name where process runs")
		nativeSession := fs.String("native-session", "", "Harness native session ID")
		var tags stringSliceFlag
		fs.Var(&tags, "tag", "Tag to attach (repeatable)")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*harness) == "" {
			return fmt.Errorf("--harness is required (usage: tawl agents register --harness <name> [flags])")
		}
		detail, err := cli.RegisterAgent(ctx, store.RegisterExternalAgentReq{
			ID:              *id,
			Name:            *name,
			Harness:         *harness,
			Kind:            *kind,
			ParentID:        *parent,
			Charter:         *charter,
			State:           *state,
			Cwd:             *cwd,
			WorktreePath:    *worktree,
			WorktreeBranch:  *branch,
			TmuxTarget:      *tmuxTarget,
			PID:             *pid,
			Host:            *host,
			NativeSessionID: *nativeSession,
			Tags:            tags,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(detail, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentInspect(os.Stdout, detail)
		return nil

	case "update":
		fs := flag.NewFlagSet("agents update", flag.ContinueOnError)
		state := fs.String("state", "", "Agent state (active|idle|paused|unknown)")
		name := fs.String("name", "", "Display name")
		tmuxTarget := fs.String("tmux", "", "tmux target")
		pid := fs.Int("pid", 0, "OS process ID")
		host := fs.String("host", "", "Host name")
		nativeSession := fs.String("native-session", "", "Harness native session ID")
		blocked := fs.Bool("blocked", false, "Blocked status")
		charter := fs.String("charter", "", "Agent charter")
		asJSON := fs.Bool("json", false, "Output JSON")
		agentID, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(agentID) == "" {
			return fmt.Errorf("usage: tawl agents update <id> [--state ...] [--name ...] [--tmux ...] [--pid N] [--native-session ...] [--blocked] [--charter ...] [--json]")
		}
		visited := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
		var patch store.ExternalAgentPatch
		if visited["state"] {
			patch.State = state
		}
		if visited["name"] {
			patch.Name = name
		}
		if visited["tmux"] {
			patch.TmuxTarget = tmuxTarget
		}
		if visited["pid"] {
			patch.PID = pid
		}
		if visited["host"] {
			patch.Host = host
		}
		if visited["native-session"] {
			patch.NativeSessionID = nativeSession
		}
		if visited["blocked"] {
			patch.Blocked = blocked
		}
		if visited["charter"] {
			patch.Charter = charter
		}
		detail, err := cli.UpdateAgent(ctx, agentID, patch)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(detail, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentInspect(os.Stdout, detail)
		return nil

	case "retire":
		fs := flag.NewFlagSet("agents retire", flag.ContinueOnError)
		childPolicy := fs.String("child-policy", string(store.RetireRejectIfActive), "Child policy: reject_if_active|cascade_retire|reparent_to_grandparent")
		asJSON := fs.Bool("json", false, "Output JSON")
		agentID, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(agentID) == "" {
			return fmt.Errorf("usage: tawl agents retire <id> [--child-policy reject_if_active|cascade_retire|reparent_to_grandparent] [--json]")
		}
		agt, err := cli.RetireAgent(ctx, agentID, store.RetireChildPolicy(*childPolicy))
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(agt, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Printf("Retired agent %s (state=%s retired_at=%s)\n", agt.ID, agt.State, agt.RetiredAt)
		return nil

	case "tree":
		fs := flag.NewFlagSet("agents tree", flag.ContinueOnError)
		depth := fs.Int("depth", 10, "Maximum tree depth")
		asJSON := fs.Bool("json", false, "Output JSON")
		agentID, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(agentID) == "" {
			return fmt.Errorf("usage: tawl agents tree <agent-id> [--depth N] [--json]")
		}
		tree, err := cli.GetAgentTree(ctx, agentID, *depth)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(tree, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentTree(os.Stdout, tree, "", true, true)
		return nil

	case "inspect":
		fs := flag.NewFlagSet("agents inspect", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		target, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(target) == "" {
			return fmt.Errorf("usage: tawl agents inspect <id|ref> [--json]")
		}
		agentID := target
		var detail store.AgentDetail
		var detailErr error
		if strings.Contains(target, ":") {
			res, err := cli.ResolveRef(ctx, target)
			if err != nil {
				return err
			}
			switch res.Kind {
			case "agent", "session":
				agentID = res.ID
			default:
				if *asJSON {
					b, _ := json.MarshalIndent(res, "", "  ")
					fmt.Println(string(b))
					return nil
				}
				fmt.Printf("Resolved %s -> %s (%s)\n", res.Ref, res.Canonical, res.Kind)
				return nil
			}
			detail, detailErr = cli.GetAgent(ctx, agentID)
		} else {
			detail, detailErr = cli.GetAgent(ctx, agentID)
			if detailErr != nil {
				res, rerr := cli.ResolveRef(ctx, target)
				if rerr != nil {
					return rerr
				}
				switch res.Kind {
				case "agent", "session":
					detail, detailErr = cli.GetAgent(ctx, res.ID)
				default:
					if *asJSON {
						b, _ := json.MarshalIndent(res, "", "  ")
						fmt.Println(string(b))
						return nil
					}
					fmt.Printf("Resolved %s -> %s (%s)\n", res.Ref, res.Canonical, res.Kind)
					return nil
				}
			}
		}
		if detailErr != nil {
			return detailErr
		}
		if *asJSON {
			b, _ := json.MarshalIndent(detail, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentInspect(os.Stdout, detail)
		return nil

	case "tag":
		if len(args) < 4 {
			return fmt.Errorf("usage: tawl agents tag <add|rm> <agent-id> <tag> [--context TEXT]")
		}
		sub, agentID, tagName := args[1], args[2], args[3]
		switch sub {
		case "add":
			fs := flag.NewFlagSet("agents tag add", flag.ContinueOnError)
			ctxMD := fs.String("context", "", "Optional shared tag context markdown")
			if err := fs.Parse(args[4:]); err != nil {
				return err
			}
			return cli.AddAgentTag(ctx, agentID, tagName, *ctxMD)
		case "rm", "remove", "delete":
			return cli.RemoveAgentTag(ctx, agentID, tagName)
		default:
			return fmt.Errorf("unknown tag action %q (expected add|rm)", sub)
		}

	case "link":
		if len(args) < 3 {
			return fmt.Errorf("usage: tawl agents link <add|rm> <agent-id> ...")
		}
		sub, agentID := args[1], args[2]
		switch sub {
		case "add":
			fs := flag.NewFlagSet("agents link add", flag.ContinueOnError)
			prov := fs.String("provider", "", "External tracker provider (e.g. github)")
			etype := fs.String("type", "", "Entity type (e.g. pr, issue)")
			extID := fs.String("external-id", "", "Opaque external identifier")
			rawURL := fs.String("url", "", "Optional link URL")
			rel := fs.String("relation", "implements", "Relation label")
			if err := fs.Parse(args[3:]); err != nil {
				return err
			}
			lnk, err := cli.AddExternalLink(ctx, agentID, store.ExternalLink{
				Provider:   *prov,
				EntityType: *etype,
				ExternalID: *extID,
				URL:        *rawURL,
				Relation:   *rel,
			})
			if err != nil {
				return err
			}
			fmt.Println(lnk.ID)
			return nil
		case "rm", "remove", "delete":
			if len(args) < 4 {
				return fmt.Errorf("usage: tawl agents link rm <agent-id> <link-id>")
			}
			return cli.RemoveExternalLink(ctx, agentID, args[3])
		default:
			return fmt.Errorf("unknown link action %q (expected add|rm)", sub)
		}

	default:
		return fmt.Errorf("unknown agents subcommand %q (expected ls|spawn|diff|promote|tree|inspect|register|update|retire|tag|link)", args[0])
	}
}
