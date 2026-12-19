package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/tui"
	"github.com/tchoi2/yoke/internal/workspace"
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

func formatAgentTierCell(env *store.Environment) string {
	if env == nil {
		return "-"
	}
	tier := strings.TrimSpace(env.SleepTier)
	if dem := env.EffectiveDemotion(); dem != nil && tier != "" {
		if target := strings.TrimSpace(dem.TargetTier); target != "" {
			return tier + "->" + target
		}
	}
	if tier != "" {
		return tier
	}
	return "-"
}

func formatSleepBytes(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case b >= tib:
		return fmt.Sprintf("%.1f TiB", float64(b)/float64(tib))
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func writeAgentsTable(w io.Writer, agents []store.Agent) {
	fmt.Fprintf(w, "%-22s %-9s %-11s %-10s %-10s %-11s %-11s %-10s %s\n", "ID", "ORIGIN", "SOURCE", "KIND", "STATE", "TIER", "HARNESS", "COST", "NAME")
	for _, a := range agents {
		origin := a.Origin
		if origin == "" {
			origin = store.AgentOriginManaged
		}
		source := a.StateSource
		if source == "" {
			source = store.StateSourceSupervised
		}
		tier := formatAgentTierCell(a.Environment)
		fmt.Fprintf(w, "%-22s %-9s %-11s %-10s %-10s %-11s %-11s $%-9.4f %s\n", a.ID, origin, source, a.Kind, a.State, sanitizeForTerminal(tier), a.Harness, a.TotalCostUSD, sanitizeForTerminal(a.Name))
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
		label += " " + sanitizeForTerminal(node.Agent.Name)
	}
	if len(node.Tags) > 0 {
		tags := make([]string, len(node.Tags))
		for i, tg := range node.Tags {
			tags[i] = "#" + sanitizeForTerminal(tg)
		}
		label += " (" + strings.Join(tags, " ") + ")"
	}
	fmt.Fprintf(w, "%s%s%s\n", prefix, connector, label)
	for i, child := range node.Children {
		writeAgentTree(w, child, nextPrefix, i == len(node.Children)-1, false)
	}
}

type agentInspectOptions struct {
	Verbose bool
	Color   bool
	Now     time.Time
}

func shouldUseColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func shortGitOID(ref string) string {
	s := strings.TrimSpace(ref)
	if workspace.IsValidHexOID(s, workspace.ObjectFormatSHA256) || workspace.IsValidHexOID(s, workspace.ObjectFormatSHA1) {
		return s[:12]
	}
	return s
}

func formatRelativeTime(raw string, now time.Time) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return sanitizeForTerminal(s)
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	d := now.Sub(ts)
	if d < 0 {
		if -d < 2*time.Second {
			return "just now"
		}
		return ts.UTC().Format("2006-01-02 15:04Z")
	}
	switch {
	case d < time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	default:
		return ts.UTC().Format("2006-01-02")
	}
}

func formatAgeDuration(raw string, now time.Time) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return ""
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	d := now.Sub(ts)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func formatAutoRetryStatus(ar store.AgentAutoRetry, now time.Time) string {
	maxAttempts := ar.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	base := fmt.Sprintf("auto-retry %d/%d", ar.Attempts, maxAttempts)
	rawNext := strings.TrimSpace(ar.NextRetryAt)
	if rawNext == "" {
		return base
	}
	nextAt, err := time.Parse(time.RFC3339Nano, rawNext)
	if err != nil {
		nextAt, err = time.Parse(time.RFC3339, rawNext)
		if err != nil {
			return base
		}
	}
	rem := nextAt.Sub(now)
	if rem <= 0 {
		return base
	}
	secs := int(math.Ceil(rem.Seconds()))
	if secs <= 0 {
		return base
	}
	return fmt.Sprintf("%s, next in %ds", base, secs)
}

func formatStateBadge(state string, useColor bool) string {
	safe := sanitizeForTerminal(state)
	if !useColor {
		return safe
	}
	var code string
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "active", "running", "ok":
		code = "\x1b[32m" // green
	case "idle", "idle_warm":
		code = "\x1b[36m" // cyan
	case "held", "paused", "degraded", "reap_pending", "rescheduling":
		code = "\x1b[33m" // yellow
	case "error", "failed":
		code = "\x1b[31m" // red
	case "sleeping", "retired":
		code = "\x1b[2m" // dim
	default:
		return safe
	}
	return code + safe + "\x1b[0m"
}

func writeAgentInspect(w io.Writer, d store.AgentDetail) {
	writeAgentInspectWithOptions(w, d, agentInspectOptions{
		Color: shouldUseColor(w),
	})
}

func writeAgentInspectWithOptions(w io.Writer, d store.AgentDetail, opts agentInspectOptions) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	origin := d.Agent.Origin
	if origin == "" {
		origin = store.AgentOriginManaged
	}
	source := d.Agent.StateSource
	if source == "" {
		source = store.StateSourceSupervised
	}

	// Section 1: Agent summary
	if d.Agent.Name != "" && d.Agent.Name != d.Agent.ID {
		fmt.Fprintf(w, "Agent:   %s (%s)\n", sanitizeForTerminal(d.Agent.ID), sanitizeForTerminal(d.Agent.Name))
	} else {
		fmt.Fprintf(w, "Agent:   %s\n", sanitizeForTerminal(d.Agent.ID))
	}
	costStr := formatCostDisplay(d.Agent.TotalCostUSD, d.Agent.CostCapacityBilled, d.Agent.CostCapacityModels, d.Agent.CostUntracked, d.Agent.CostUntrackedModels)
	if opts.Verbose || origin != store.AgentOriginManaged {
		fmt.Fprintf(w, "State:   %s  Origin: %s  Source: %s  Kind: %s  Harness: %s  Cost: %s\n",
			formatStateBadge(string(d.Agent.State), opts.Color), origin, source,
			sanitizeForTerminal(d.Agent.Kind), sanitizeForTerminal(d.Agent.Harness), costStr)
	} else {
		fmt.Fprintf(w, "State:   %s  Kind: %s  Harness: %s  Cost: %s\n",
			formatStateBadge(string(d.Agent.State), opts.Color),
			sanitizeForTerminal(d.Agent.Kind), sanitizeForTerminal(d.Agent.Harness), costStr)
	}
	if d.Agent.Charter != "" && d.Agent.Charter != d.Agent.Name {
		fmt.Fprintf(w, "Charter: %s\n", sanitizeForTerminal(d.Agent.Charter))
	}
	if opts.Verbose && d.Agent.ActiveSessionID != "" {
		fmt.Fprintf(w, "Session: %s\n", sanitizeForTerminal(d.Agent.ActiveSessionID))
	}
	if d.Agent.Blocked {
		fmt.Fprintf(w, "Blocked: %s", sanitizeForTerminal(d.Agent.BlockedKind))
		if d.Agent.BlockedAt != "" {
			ts := formatRelativeTime(d.Agent.BlockedAt, now)
			if opts.Verbose {
				ts = sanitizeForTerminal(d.Agent.BlockedAt)
			}
			fmt.Fprintf(w, " (since %s)", ts)
		}
		if d.AutoRetry != nil && d.AutoRetry.MaxAttempts > 0 {
			fmt.Fprintf(w, "  [%s]", sanitizeForTerminal(formatAutoRetryStatus(*d.AutoRetry, now)))
		}
		fmt.Fprintln(w)
	} else if d.AutoRetry != nil && d.AutoRetry.MaxAttempts > 0 {
		fmt.Fprintf(w, "Retry:   %s\n", sanitizeForTerminal(formatAutoRetryStatus(*d.AutoRetry, now)))
	}
	if d.Hold != nil {
		if opts.Verbose {
			fmt.Fprintf(w, "Held:    wrapper_pid=%d child_pid=%d held_at=%s heartbeat_at=%s ttl=%ds\n",
				d.Hold.WrapperPID, d.Hold.ChildPID, sanitizeForTerminal(d.Hold.HeldAt), sanitizeForTerminal(d.Hold.HeartbeatAt), d.Hold.TTLSeconds)
		} else {
			fmt.Fprintf(w, "Held:    wrapper_pid=%d child_pid=%d since=%s ttl=%ds\n",
				d.Hold.WrapperPID, d.Hold.ChildPID, formatRelativeTime(d.Hold.HeldAt, now), d.Hold.TTLSeconds)
		}
	}
	if d.WorkLost {
		if d.WorkLostSummary != "" {
			fmt.Fprintf(w, "WARNING: work_lost=true (%s)\n", sanitizeForTerminal(d.WorkLostSummary))
		} else {
			fmt.Fprintln(w, "WARNING: work_lost=true (unsnapshotted remote work may have been lost)")
		}
	}
	if d.Process != nil {
		status := "active"
		if d.Process.EndedAt != "" {
			if opts.Verbose {
				status = "ended=" + d.Process.EndedAt
			} else {
				status = "ended=" + formatRelativeTime(d.Process.EndedAt, now)
			}
		}
		lastSeen := formatRelativeTime(d.Process.LastSeenAt, now)
		if opts.Verbose {
			lastSeen = sanitizeForTerminal(d.Process.LastSeenAt)
		}
		fmt.Fprintf(w, "Process: %s harness=%s host=%s pid=%d tmux=%s native_session=%s last_seen=%s (%s)\n",
			sanitizeForTerminal(d.Process.ID), sanitizeForTerminal(d.Process.Harness), sanitizeForTerminal(d.Process.Host),
			d.Process.PID, sanitizeForTerminal(d.Process.TmuxTarget), sanitizeForTerminal(d.Process.NativeSessionID),
			lastSeen, sanitizeForTerminal(status))
	}

	// Section 2: Placement / Environment
	if d.Environment != nil || d.Mount != nil {
		fmt.Fprintln(w)
		if d.Environment != nil {
			env := d.Environment
			stateLabel := formatStateBadge(env.State, opts.Color)
			switch env.State {
			case "degraded":
				degradedAt := env.DegradedSince
				if degradedAt == "" {
					degradedAt = env.UpdatedAt
				}
				if age := formatAgeDuration(degradedAt, now); age != "" {
					stateLabel = fmt.Sprintf("%s (for %s) [WARNING]", formatStateBadge("degraded", opts.Color), age)
				} else {
					stateLabel = formatStateBadge("degraded", opts.Color) + " [WARNING]"
				}
			case "reap_pending":
				stateLabel = formatStateBadge("reap_pending", opts.Color) + " [WARNING: awaiting sandbox teardown]"
			case "error":
				stateLabel = formatStateBadge("error", opts.Color) + " [ERROR]"
			}
			if opts.Verbose {
				fmt.Fprintf(w, "Environment: %s kind=%s state=%s\n", sanitizeForTerminal(env.ID), sanitizeForTerminal(env.Kind), stateLabel)
			} else {
				fmt.Fprintf(w, "Environment: kind=%s state=%s\n", sanitizeForTerminal(env.Kind), stateLabel)
			}
			if d.Mount != nil && !opts.Verbose {
				fmt.Fprintf(w, "  Isolation:     %s (%s)\n", sanitizeForTerminal(d.Mount.IsolationLevel), sanitizeForTerminal(d.Mount.AccessMode))
			}
			isRemote := env.Kind == store.EnvKindRemoteSandbox || env.DriverName != "" || env.SandboxID != "" || env.RemoteRef != "" || env.LastSnapshotID != ""
			if isRemote {
				if env.DriverName != "" {
					fmt.Fprintf(w, "  Driver:        %s\n", sanitizeForTerminal(env.DriverName))
				}
				if env.SandboxID != "" {
					fmt.Fprintf(w, "  Sandbox:       %s\n", sanitizeForTerminal(env.SandboxID))
				}
				if opts.Verbose && env.RemoteRef != "" {
					fmt.Fprintf(w, "  Remote ref:    %s\n", sanitizeForTerminal(env.RemoteRef))
				}
				if opts.Verbose && env.WorkspaceID != "" {
					fmt.Fprintf(w, "  Workspace:     %s\n", sanitizeForTerminal(env.WorkspaceID))
				}
				lastSnap := env.LastSnapshotID
				if lastSnap == "" {
					lastSnap = "(none)"
				}
				fmt.Fprintf(w, "  Last snapshot: %s\n", sanitizeForTerminal(lastSnap))
				if env.EgressProfile != "" {
					fmt.Fprintf(w, "  Egress:        %s\n", sanitizeForTerminal(env.EgressProfile))
				}
				if env.RepoRef != "" {
					repoRef := shortGitOID(env.RepoRef)
					if opts.Verbose {
						repoRef = env.RepoRef
					}
					fmt.Fprintf(w, "  Repo ref:      %s\n", sanitizeForTerminal(repoRef))
				}
			}
			dem := env.EffectiveDemotion()
			if tier := strings.TrimSpace(env.SleepTier); tier != "" {
				tierLabel := tier
				if dem != nil && strings.TrimSpace(dem.TargetTier) != "" {
					tierLabel = tier + "->" + strings.TrimSpace(dem.TargetTier)
				}
				fmt.Fprintf(w, "  Sleep tier:    %s\n", sanitizeForTerminal(tierLabel))
			}
			if gen := strings.TrimSpace(env.FilesystemGenerationID); gen != "" {
				fmt.Fprintf(w, "  Generation:    %s\n", sanitizeForTerminal(gen))
			}
			if env.HeldMemoryBytes > 0 {
				fmt.Fprintf(w, "  Held memory:   %s\n", formatSleepBytes(env.HeldMemoryBytes))
			}
			if env.HeldDiskBytes > 0 {
				fmt.Fprintf(w, "  Held disk:     %s\n", formatSleepBytes(env.HeldDiskBytes))
			}
			if pk := strings.TrimSpace(env.PlacementKey); pk != "" {
				fmt.Fprintf(w, "  Placement key: %s\n", sanitizeForTerminal(pk))
			}
			if wp := strings.TrimSpace(env.LastWakePath); wp != "" {
				fmt.Fprintf(w, "  Last wake:     %s\n", sanitizeForTerminal(wp))
			}
			if dr := strings.TrimSpace(env.DemotionReason); dr != "" {
				fmt.Fprintf(w, "  Demotion reason: %s\n", sanitizeForTerminal(dr))
			}
			if dem != nil {
				demLine := sanitizeForTerminal(dem.State)
				if target := strings.TrimSpace(dem.TargetTier); target != "" {
					demLine += " -> " + sanitizeForTerminal(target)
				}
				var meta []string
				if reason := strings.TrimSpace(dem.Reason); reason != "" {
					meta = append(meta, "reason="+sanitizeForTerminal(reason))
				}
				if elapsed := formatAgeDuration(dem.StartedAt, now); elapsed != "" {
					meta = append(meta, "elapsed="+elapsed)
				}
				if len(meta) > 0 {
					demLine += " (" + strings.Join(meta, ", ") + ")"
				}
				fmt.Fprintf(w, "  Demotion:      %s\n", demLine)
			}
			if env.State == "degraded" && opts.Verbose {
				degradedAt := env.DegradedSince
				if degradedAt == "" {
					degradedAt = env.UpdatedAt
				}
				if degradedAt != "" {
					fmt.Fprintf(w, "  Degraded since: %s\n", sanitizeForTerminal(degradedAt))
				}
			}
			if env.LastError != "" {
				fmt.Fprintf(w, "  Last error:    %s\n", sanitizeForTerminal(env.LastError))
			}
		}
		if d.Mount != nil && (opts.Verbose || d.Environment == nil) {
			fmt.Fprintf(w, "Mount:   ws=%s env=%s isolation=%s mode=%s\n",
				sanitizeForTerminal(d.Mount.WorkspaceID), sanitizeForTerminal(d.Mount.EnvironmentID),
				sanitizeForTerminal(d.Mount.IsolationLevel), sanitizeForTerminal(d.Mount.AccessMode))
		}
	}

	// Section 3: Tags / Edges / Links (if present)
	if len(d.Tags) > 0 || len(d.Edges) > 0 || len(d.ExternalLinks) > 0 {
		fmt.Fprintln(w)
	}
	if len(d.Tags) > 0 {
		names := make([]string, len(d.Tags))
		for i, tg := range d.Tags {
			names[i] = sanitizeForTerminal(tg.Name)
		}
		fmt.Fprintf(w, "Tags:    %s\n", strings.Join(names, ", "))
	}
	if len(d.Edges) > 0 {
		fmt.Fprintln(w, "Edges:")
		for _, e := range d.Edges {
			if e.ValidTo != "" {
				fmt.Fprintf(w, "  %s --[%s]--> %s (closed %s)\n", sanitizeForTerminal(e.FromAgentID), sanitizeForTerminal(string(e.EdgeType)), sanitizeForTerminal(e.ToAgentID), sanitizeForTerminal(e.ValidTo))
			} else {
				fmt.Fprintf(w, "  %s --[%s]--> %s\n", sanitizeForTerminal(e.FromAgentID), sanitizeForTerminal(string(e.EdgeType)), sanitizeForTerminal(e.ToAgentID))
			}
		}
	}
	if len(d.ExternalLinks) > 0 {
		fmt.Fprintln(w, "Links:")
		for _, l := range d.ExternalLinks {
			fmt.Fprintf(w, "  [%s] %s/%s %s (%s) %s\n",
				sanitizeForTerminal(l.ID), sanitizeForTerminal(l.Provider), sanitizeForTerminal(l.EntityType),
				sanitizeForTerminal(l.ExternalID), sanitizeForTerminal(l.Relation), sanitizeForTerminal(l.URL))
		}
	}

	// Section 4: Recent Tasks
	if len(d.Tasks) > 0 {
		fmt.Fprintf(w, "\nRecent Tasks (%d):\n", len(d.Tasks))
		for _, t := range d.Tasks {
			ts := formatRelativeTime(t.CreatedAt, now)
			if opts.Verbose {
				ts = sanitizeForTerminal(t.CreatedAt)
			}
			preview := singleLineSummary(t.Prompt, 80)
			if preview != "" {
				fmt.Fprintf(w, "  %s [%s] %s  %s\n", sanitizeForTerminal(t.ID), t.Status, ts, preview)
			} else {
				fmt.Fprintf(w, "  %s [%s] %s\n", sanitizeForTerminal(t.ID), t.Status, ts)
			}
		}
	}
}

func writeAgentSpawn(w io.Writer, resp api.SpawnManagedAgentResponse) {
	if resp.Agent.Name != "" && resp.Agent.Name != resp.Agent.ID {
		fmt.Fprintf(w, "Spawned agent %s (%s)\n", sanitizeForTerminal(resp.Agent.ID), sanitizeForTerminal(resp.Agent.Name))
	} else {
		fmt.Fprintf(w, "Spawned agent %s\n", sanitizeForTerminal(resp.Agent.ID))
	}
	fmt.Fprintf(w, "State:     %s  Harness: %s", resp.Agent.State, sanitizeForTerminal(resp.Agent.Harness))
	if resp.SpecPin != "" {
		fmt.Fprintf(w, "  Spec: %s", sanitizeForTerminal(resp.SpecPin))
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
			fmt.Fprintf(w, " driver=%s", sanitizeForTerminal(driver))
		}
		if iso != "" {
			fmt.Fprintf(w, " isolation=%s", sanitizeForTerminal(iso))
		}
		if egress != "" {
			fmt.Fprintf(w, " egress=%s", sanitizeForTerminal(egress))
		}
		if repoRef != "" {
			fmt.Fprintf(w, " repo_ref=%s", sanitizeForTerminal(repoRef))
		}
		if wsID != "" {
			fmt.Fprintf(w, " workspace=%s", sanitizeForTerminal(wsID))
		}
		fmt.Fprintln(w)
	}
	if resp.FoundingTaskID != "" {
		fmt.Fprintf(w, "Task:      %s\n", resp.FoundingTaskID)
	}
	for _, warn := range resp.CompiledPolicy.Warnings {
		if resp.DirtyCheckoutNotice != "" && warn == resp.DirtyCheckoutNotice {
			continue
		}
		fmt.Fprintf(w, "Warning:   %s\n", sanitizeForTerminal(warn))
	}
}

func writeAgentDiff(w io.Writer, rep workspace.DiffReport) {
	fmt.Fprintf(w, "Workspace: %s  Base: %s  Candidate: %s  Blocked: %v\n",
		sanitizeForTerminal(rep.WorkspaceID), sanitizeForTerminal(rep.BaseSnapshotID), sanitizeForTerminal(rep.CandidateSnapshotID), rep.Blocked)
	if len(rep.Changes) == 0 {
		fmt.Fprintln(w, "  (no changes)")
	} else {
		for _, ch := range rep.Changes {
			labelSuffix := ""
			if len(ch.Labels) > 0 {
				safeLabels := make([]string, 0, len(ch.Labels))
				for _, lbl := range ch.Labels {
					safeLabels = append(safeLabels, sanitizeForTerminal(lbl))
				}
				labelSuffix = "  [" + strings.Join(safeLabels, ", ") + "]"
			}
			switch ch.Action {
			case "add":
				fmt.Fprintf(w, "  A  %s%s\n", sanitizeForTerminal(ch.Path), labelSuffix)
			case "modify":
				fmt.Fprintf(w, "  M  %s%s\n", sanitizeForTerminal(ch.Path), labelSuffix)
			case "delete":
				fmt.Fprintf(w, "  D  %s%s\n", sanitizeForTerminal(ch.Path), labelSuffix)
			case "rename":
				fmt.Fprintf(w, "  R  %s -> %s%s\n", sanitizeForTerminal(ch.OldPath), sanitizeForTerminal(ch.Path), labelSuffix)
			default:
				if ch.Target != "" {
					fmt.Fprintf(w, "  %s  %s -> %s%s\n", sanitizeForTerminal(ch.Action), sanitizeForTerminal(ch.Path), sanitizeForTerminal(ch.Target), labelSuffix)
				} else {
					fmt.Fprintf(w, "  %s  %s%s\n", sanitizeForTerminal(ch.Action), sanitizeForTerminal(ch.Path), labelSuffix)
				}
			}
		}
	}
	if len(rep.Violations) > 0 {
		fmt.Fprintf(w, "Violations (%d):\n", len(rep.Violations))
		for _, v := range rep.Violations {
			if v.Detail != "" {
				fmt.Fprintf(w, "  [%s] %s %s (%s)\n",
					sanitizeForTerminal(v.Policy), sanitizeForTerminal(v.Action), sanitizeForTerminal(v.Path), sanitizeForTerminal(v.Detail))
			} else {
				fmt.Fprintf(w, "  [%s] %s %s\n",
					sanitizeForTerminal(v.Policy), sanitizeForTerminal(v.Action), sanitizeForTerminal(v.Path))
			}
		}
	}
	if rep.Error != "" {
		fmt.Fprintf(w, "Error: %s\n", sanitizeForTerminal(rep.Error))
	}
	if rep.Patch != "" {
		fmt.Fprintln(w)
		safePatch := sanitizeForTerminal(rep.Patch)
		fmt.Fprint(w, safePatch)
		if !strings.HasSuffix(safePatch, "\n") {
			fmt.Fprintln(w)
		}
	}
}

func writeAgentPromote(w io.Writer, res workspace.ExportResult) {
	fmt.Fprintf(w, "Promoted workspace %s\n", sanitizeForTerminal(res.WorkspaceID))
	if res.TargetRef != "" {
		fmt.Fprintf(w, "Target ref: %s\n", sanitizeForTerminal(res.TargetRef))
	}
	if res.CommitOID != "" {
		fmt.Fprintf(w, "Commit OID: %s\n", sanitizeForTerminal(res.CommitOID))
	}
	if res.Format != "" {
		fmt.Fprintf(w, "Format:     %s\n", sanitizeForTerminal(string(res.Format)))
	}
	fmt.Fprintf(w, "Changes:    %d file(s)\n", len(res.Diff.Changes))
	if res.BundlePath != "" {
		fmt.Fprintf(w, "Bundle:     %s\n", sanitizeForTerminal(res.BundlePath))
	}
	if res.Patch != "" {
		fmt.Fprintln(w, sanitizeForTerminal(res.Patch))
	}
}

func writeIndentedMultilineField(w io.Writer, prefix, label, text string) {
	clean := sanitizeForTerminal(strings.TrimSpace(text))
	if clean == "" {
		return
	}
	if !strings.Contains(clean, "\n") {
		fmt.Fprintf(w, "%s%s: %s\n", prefix, label, clean)
		return
	}
	fmt.Fprintf(w, "%s%s:\n", prefix, label)
	bodyIndent := prefix + "  "
	for _, line := range strings.Split(clean, "\n") {
		if line == "" {
			fmt.Fprintln(w)
		} else {
			fmt.Fprintf(w, "%s%s\n", bodyIndent, line)
		}
	}
}

func writeAgentLogs(w io.Writer, logs api.AgentLogsResponse) {
	writeAgentLogsWithOptions(w, logs, false)
}

func writeAgentLogsWithOptions(w io.Writer, logs api.AgentLogsResponse, compact bool) {
	label := sanitizeForTerminal(logs.AgentID)
	if logs.Name != "" && logs.Name != logs.AgentID {
		label = fmt.Sprintf("%s (%s)", sanitizeForTerminal(logs.AgentID), sanitizeForTerminal(logs.Name))
	}
	fmt.Fprintf(w, "Agent: %s  State: %s  Harness: %s\n", label, logs.State, sanitizeForTerminal(logs.Harness))
	if len(logs.Events) > 0 {
		events := store.SortAgentEventsChronological(logs.Events)
		fmt.Fprintf(w, "\nEvents (%d):\n", len(events))
		for _, ev := range events {
			fmt.Fprintf(w, "  %s [%s] %s\n", sanitizeForTerminal(ev.CreatedAt), sanitizeForTerminal(ev.Kind), sanitizeForTerminal(ev.Summary))
		}
	}
	if len(logs.Tasks) > 0 {
		tasks := store.SortTasksChronological(logs.Tasks)
		fmt.Fprintf(w, "\nTasks (%d):\n", len(tasks))
		for _, tk := range tasks {
			outcome := tk.Outcome
			if outcome == "" {
				outcome = string(tk.Status)
			}
			fmt.Fprintf(w, "  %s [%s/%s] %s\n", sanitizeForTerminal(tk.ID), tk.Status, sanitizeForTerminal(outcome), sanitizeForTerminal(tk.CreatedAt))
			if p := strings.TrimSpace(tk.Prompt); p != "" {
				if compact {
					fmt.Fprintf(w, "    Prompt: %s\n", singleLineSummary(p, 160))
				} else {
					writeIndentedMultilineField(w, "    ", "Prompt", p)
				}
			}
			if r := strings.TrimSpace(tk.Report); r != "" {
				if compact {
					fmt.Fprintf(w, "    Report: %s\n", singleLineSummary(r, 240))
				} else {
					writeIndentedMultilineField(w, "    ", "Report", r)
				}
			}
		}
	} else {
		fmt.Fprintln(w, "\nTasks: (none)")
	}
	if len(logs.Messages) > 0 {
		fmt.Fprintf(w, "\nTranscript (%d):\n", len(logs.Messages))
		for _, m := range logs.Messages {
			header := fmt.Sprintf("[%s] %s", sanitizeForTerminal(m.CreatedAt), sanitizeForTerminal(m.Role))
			if compact {
				fmt.Fprintf(w, "  %s: %s\n", header, singleLineSummary(m.Text, 240))
			} else {
				writeIndentedMultilineField(w, "  ", header, m.Text)
			}
		}
	}
	if len(logs.TrajectoryEvents) > 0 {
		fmt.Fprintf(w, "\nTrajectory Events (%d):\n", len(logs.TrajectoryEvents))
		for _, ev := range logs.TrajectoryEvents {
			fmt.Fprintf(w, "  #%d %s [%s/%s] %s\n", ev.Seq, sanitizeForTerminal(ev.Timestamp), sanitizeForTerminal(string(ev.Layer)), sanitizeForTerminal(ev.Type), singleLineSummary(ev.PayloadJSON, 160))
		}
	}
}

func singleLineSummary(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", " "), "\n", " "))
	s = sanitizeForTerminal(s)
	if max > 3 && len(s) > max {
		return s[:max-3] + "..."
	}
	return s
}

func isTerminalTaskStatus(st store.TaskStatus) bool {
	switch st {
	case store.TaskStatusCompleted, store.TaskStatusFailed, store.TaskStatusCanceled, store.TaskStatusRejected:
		return true
	default:
		return false
	}
}

func isSettledAgentState(st store.AgentState) bool {
	switch st {
	case store.AgentStateIdle, store.AgentStateIdleWarm, store.AgentStateSleeping, store.AgentStateRetired, store.AgentStateHeld:
		return true
	default:
		return false
	}
}

func formatPromoteError(err error) error {
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || len(apiErr.Violations) == 0 {
		return err
	}
	var b strings.Builder
	b.WriteString(sanitizeForTerminal(apiErr.Error()))
	b.WriteString("\nLayer 4 policy violations:")
	for _, v := range apiErr.Violations {
		fmt.Fprintf(&b, "\n  [%s] %s %s", sanitizeForTerminal(v.Policy), sanitizeForTerminal(v.Action), sanitizeForTerminal(v.Path))
		if v.Detail != "" {
			fmt.Fprintf(&b, " (%s)", sanitizeForTerminal(v.Detail))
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
		harness := fs.String("harness", "", "Filter by harness (e.g. yoke|codex|opencode|claude-code)")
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
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{
			"remote":          true,
			"strict-security": true,
			"allow-advisory":  true,
			"window":          true,
			"focus":           true,
			"json":            true,
		})
		fs := flag.NewFlagSet("agents spawn", flag.ContinueOnError)
		specRef := fs.String("spec", "", "Agent spec reference (defaults to [sandbox] default_spec with --remote)")
		id := fs.String("id", "", "Agent ID (UUID generated if empty)")
		name := fs.String("name", "", "Display name")
		kind := fs.String("kind", "", "Agent kind")
		workDir := fs.String("work-dir", ".", "Workspace directory (default .)")
		worktree := fs.String("worktree", "", "Existing git worktree path (binds local workspace or serves as remote repo source)")
		prompt := fs.String("prompt", "", "Initial founding task prompt")
		harness := fs.String("harness", "", "Harness name (e.g. yoke-native)")
		isolation := fs.String("isolation", "", "Isolation level (I1|I2|I3|I4)")
		remoteFlag := fs.Bool("remote", false, "Place agent in a remote sandbox using [sandbox] defaults")
		driver := fs.String("driver", "", "Remote sandbox driver name from [[sandbox.drivers]]")
		egressProfile := fs.String("egress-profile", "", "Named egress profile for remote sandbox")
		repoRef := fs.String("repo-ref", "", "Git ref to hydrate in remote workspace (pinned to commit OID; default HEAD)")
		parent := fs.String("parent", "", "Parent agent ID")
		budget := fs.Float64("budget", 0, "USD budget cap for spawned agent")
		accessMode := fs.String("access-mode", "", "Workspace access mode (rw|ro)")
		var rwPaths, roPaths, deniedPaths stringSliceFlag
		fs.Var(&rwPaths, "rw-path", "Workspace rw_paths entry (repeatable)")
		fs.Var(&roPaths, "ro-path", "Workspace ro_paths entry (repeatable)")
		fs.Var(&deniedPaths, "denied-path", "Workspace denied_paths entry (repeatable)")
		strictSec := fs.Bool("strict-security", false, "Fail closed on security policy gaps")
		allowAdv := fs.Bool("allow-advisory", false, "Allow advisory-only policy slots")
		windowFlag := fs.Bool("window", false, "Open a tmux window running 'yoke attach <id>' after spawning")
		tmuxSession := fs.String("tmux-session", "", "Target tmux session name for --window (defaults to current session inside tmux)")
		focusFlag := fs.Bool("focus", false, "Focus the tmux window opened by --window (default opens detached)")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		visited := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
		targetSpec := strings.TrimSpace(*specRef)
		targetPrompt := strings.TrimSpace(*prompt)
		if len(pos) > 0 {
			if targetSpec != "" {
				if targetPrompt == "" {
					targetPrompt = strings.TrimSpace(strings.Join(pos, " "))
				}
			} else if *remoteFlag && targetPrompt == "" && (len(pos) > 1 || strings.ContainsAny(pos[0], " \t\n")) {
				targetPrompt = strings.TrimSpace(strings.Join(pos, " "))
			} else {
				targetSpec = strings.TrimSpace(pos[0])
				if len(pos) > 1 && targetPrompt == "" {
					targetPrompt = strings.TrimSpace(strings.Join(pos[1:], " "))
				}
			}
		}
		targetDriver := strings.TrimSpace(*driver)
		if *remoteFlag {
			if targetDriver == "" {
				targetDriver = strings.TrimSpace(cfg.Sandbox.DefaultDriver)
			}
			if targetSpec == "" {
				targetSpec = strings.TrimSpace(cfg.Sandbox.DefaultSpec)
			}
		}
		if targetSpec == "" && !*remoteFlag {
			return fmt.Errorf("--spec is required (usage: yoke agents spawn --spec <ref> [--remote] [--name ...] [--work-dir DIR | --worktree PATH] [--window [--tmux-session S] [--focus]] [--driver NAME] [--isolation I3] [--egress-profile NAME] [--repo-ref REF] [--prompt TEXT] [--json])")
		}
		wd := strings.TrimSpace(*workDir)
		if wd == "" {
			wd = "."
		}
		if absWD, aerr := filepath.Abs(wd); aerr == nil {
			wd = absWD
		}
		wtPath := strings.TrimSpace(*worktree)
		if wtPath != "" {
			if absWT, aerr := filepath.Abs(wtPath); aerr == nil {
				wtPath = absWT
			}
			if visited["work-dir"] && filepath.Clean(wd) != filepath.Clean(wtPath) {
				return fmt.Errorf("--worktree (%s) and --work-dir (%s) conflict; pass only one", wtPath, wd)
			}
			wd = wtPath
		}
		resp, err := cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{
			Managed:        true,
			Remote:         *remoteFlag,
			SpecRef:        targetSpec,
			WorkDir:        wd,
			BudgetUSD:      *budget,
			Prompt:         targetPrompt,
			IsolationLevel: *isolation,
			AccessMode:     *accessMode,
			RWPaths:        rwPaths,
			ROPaths:        roPaths,
			DeniedPaths:    deniedPaths,
			StrictSecurity: *strictSec,
			AllowAdvisory:  *allowAdv,
			Driver:         targetDriver,
			EgressProfile:  *egressProfile,
			RepoRef:        *repoRef,
			RegisterExternalAgentReq: store.RegisterExternalAgentReq{
				ID:           *id,
				Name:         *name,
				Kind:         *kind,
				Harness:      *harness,
				ParentID:     *parent,
				WorktreePath: wtPath,
			},
		})
		if err != nil {
			return err
		}
		if resp.DirtyCheckoutNotice != "" {
			fmt.Fprintf(os.Stderr, "Notice: %s\n", sanitizeForTerminal(resp.DirtyCheckoutNotice))
		}
		var winRes *tmuxWindowResult
		if *windowFlag {
			opened, werr := openAgentTmuxWindow(ctx, tmuxWindowOptions{
				AgentID:     resp.Agent.ID,
				AgentName:   resp.Agent.Name,
				WorkDir:     wd,
				SessionName: strings.TrimSpace(*tmuxSession),
				Focus:       *focusFlag,
				SocketPath:  cfg.SocketPath,
				ServerURL:   cfg.Server,
				DataDir:     cfg.DataDir,
				AuthToken:   cfg.AuthToken,
			})
			if werr != nil {
				return fmt.Errorf("spawned agent %s, but failed to open tmux window: %w", resp.Agent.ID, werr)
			}
			winRes = &opened
		}
		if *asJSON {
			if winRes != nil {
				out := struct {
					api.SpawnManagedAgentResponse
					TmuxWindow *tmuxWindowResult `json:"tmux_window,omitempty"`
				}{
					SpawnManagedAgentResponse: resp,
					TmuxWindow:                winRes,
				}
				b, _ := json.MarshalIndent(out, "", "  ")
				fmt.Println(string(b))
				return nil
			}
			b, _ := json.MarshalIndent(resp, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentSpawn(os.Stdout, resp)
		if winRes != nil {
			if winRes.OutsideTmux {
				fmt.Fprintln(os.Stdout, winRes.AttachCommand)
			} else {
				fmt.Fprintf(os.Stdout, "Window:    %s:%s (%s)\n",
					sanitizeForTerminal(winRes.SessionName),
					sanitizeForTerminal(winRes.WindowIndex),
					sanitizeForTerminal(winRes.WindowName),
				)
			}
		}
		return nil

	case "send":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{
			"wait":  true,
			"steer": true,
			"json":  true,
		})
		fs := flag.NewFlagSet("agents send", flag.ContinueOnError)
		waitFlag := fs.Bool("wait", false, "Wait until the turn settles and print the task report")
		timeout := fs.Duration("timeout", 300*time.Second, "Maximum duration to wait with --wait")
		steerFlag := fs.Bool("steer", false, "Deliver as mid-turn steer instead of follow_up")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 2 {
			return fmt.Errorf("usage: yoke agents send <target> <message...> [--wait] [--timeout 300s] [--steer] [--json]")
		}
		target := strings.TrimSpace(pos[0])
		msg := strings.TrimSpace(strings.Join(pos[1:], " "))
		if target == "" || msg == "" {
			return fmt.Errorf("usage: yoke agents send <target> <message...> [--wait] [--timeout 300s] [--steer] [--json]")
		}

		var (
			res orchestrator.InboxDeliverResult
			err error
		)
		sendStart := time.Now().UTC()
		if *steerFlag {
			res, err = cli.SteerAgentWithRequest(ctx, target, api.SteerAgentRequest{
				SenderID:   "human",
				Body:       msg,
				CreateTask: *waitFlag,
			})
		} else {
			res, err = cli.DeliverAgentInbox(ctx, target, orchestrator.InboxDeliverRequest{
				SenderID:   "human",
				Mode:       "follow_up",
				Urgency:    "immediate",
				Body:       msg,
				CreateTask: *waitFlag,
			})
		}
		if err != nil {
			return err
		}
		canonicalID := strings.TrimSpace(res.AgentID)
		if canonicalID == "" {
			canonicalID = target
		}
		if !*waitFlag {
			if *asJSON {
				b, _ := json.MarshalIndent(res, "", "  ")
				fmt.Println(string(b))
				return nil
			}
			fmt.Printf("Delivered inbox item %d to %s (mode=%s effective=%s mid_turn=%v)\n",
				res.InboxItemID, sanitizeForTerminal(canonicalID), res.Mode, res.EffectiveMode, res.DeliveredMidTurn)
			return nil
		}

		waitTaskID := strings.TrimSpace(res.TaskID)
		waitDur := *timeout
		if waitDur <= 0 {
			waitDur = 300 * time.Second
		}
		waitCtx, cancel := context.WithTimeout(ctx, waitDur)
		defer cancel()

		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()

		for {
			detail, gerr := cli.GetAgent(waitCtx, canonicalID)
			if gerr != nil {
				if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
					return fmt.Errorf("timed out after %s waiting for agent %s to settle", waitDur, canonicalID)
				}
				return gerr
			}

			var settledTask *store.Task
			if waitTaskID != "" {
				for i := range detail.Tasks {
					tk := detail.Tasks[i]
					if tk.ID == waitTaskID && isTerminalTaskStatus(tk.Status) {
						settledTask = &tk
						break
					}
				}
			} else if isSettledAgentState(detail.Agent.State) {
				for i := range detail.Tasks {
					tk := detail.Tasks[i]
					if isTerminalTaskStatus(tk.Status) {
						settledTask = &tk
						break
					}
				}
			}
			if settledTask != nil && (isSettledAgentState(detail.Agent.State) || detail.Agent.Blocked) {
				if *asJSON {
					b, _ := json.MarshalIndent(map[string]any{
						"delivery": res,
						"agent":    detail.Agent,
						"task":     settledTask,
					}, "", "  ")
					fmt.Println(string(b))
				} else if strings.TrimSpace(settledTask.Report) != "" {
					fmt.Println(sanitizeForTerminal(settledTask.Report))
				} else {
					fmt.Printf("Task %s %s (%s)\n", sanitizeForTerminal(settledTask.ID), settledTask.Status, sanitizeForTerminal(settledTask.Outcome))
				}
				if settledTask.Status != store.TaskStatusCompleted {
					return fmt.Errorf("agent %s task %s %s", canonicalID, settledTask.ID, firstNonEmptyCLI(settledTask.Outcome, string(settledTask.Status)))
				}
				return nil
			}
			if detail.Agent.Blocked && settledTask == nil {
				// If the agent was already blocked before this send, give the
				// reconciler a brief window to evaluate the newly enqueued turn
				// (which either clears Blocked or re-blocks with a fresh BlockedAt).
				if waitTaskID != "" && detail.Agent.BlockedAt != "" && time.Since(sendStart) < 3*time.Second {
					blockedTS, perr := time.Parse(time.RFC3339Nano, detail.Agent.BlockedAt)
					if perr != nil {
						blockedTS, perr = time.Parse(time.RFC3339, detail.Agent.BlockedAt)
					}
					if perr == nil && blockedTS.Before(sendStart.Add(-50*time.Millisecond)) {
						select {
						case <-waitCtx.Done():
							return fmt.Errorf("timed out after %s waiting for agent %s to settle (state=%s)", waitDur, canonicalID, detail.Agent.State)
						case <-ticker.C:
							continue
						}
					}
				}
				if *asJSON {
					b, _ := json.MarshalIndent(map[string]any{
						"delivery": res,
						"agent":    detail.Agent,
					}, "", "  ")
					fmt.Println(string(b))
				}
				return fmt.Errorf("agent %s is blocked (%s)", canonicalID, sanitizeForTerminal(detail.Agent.BlockedKind))
			}
			if detail.Agent.State == store.AgentStateRetired {
				if *asJSON {
					b, _ := json.MarshalIndent(map[string]any{
						"delivery": res,
						"agent":    detail.Agent,
					}, "", "  ")
					fmt.Println(string(b))
				}
				return fmt.Errorf("agent %s retired while waiting", canonicalID)
			}

			select {
			case <-waitCtx.Done():
				return fmt.Errorf("timed out after %s waiting for agent %s to settle (state=%s)", waitDur, canonicalID, detail.Agent.State)
			case <-ticker.C:
			}
		}

	case "steer":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"json": true})
		fs := flag.NewFlagSet("agents steer", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 2 {
			return fmt.Errorf("usage: yoke agents steer <target> <message...> [--json]")
		}
		target := strings.TrimSpace(pos[0])
		msg := strings.TrimSpace(strings.Join(pos[1:], " "))
		if target == "" || msg == "" {
			return fmt.Errorf("usage: yoke agents steer <target> <message...> [--json]")
		}
		res, err := cli.SteerAgent(ctx, target, "human", msg, "")
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Printf("Steered %s (inbox_item=%d effective=%s mid_turn=%v)\n",
			sanitizeForTerminal(target), res.InboxItemID, res.EffectiveMode, res.DeliveredMidTurn)
		return nil

	case "wake":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"json": true, "fresh": true, "force-recover": true, "skip-snapshot": true})
		fs := flag.NewFlagSet("agents wake", flag.ContinueOnError)
		mode := fs.String("mode", "auto", "Wake mode: auto|resume|fresh")
		fresh := fs.Bool("fresh", false, "Alias for --mode fresh (start a fresh conversation)")
		forceRecover := fs.Bool("force-recover", false, "Clear crash_recovery_stalled block and trigger a fresh local crash recovery attempt")
		skipSnapshot := fs.Bool("skip-snapshot", false, "With --force-recover, recover stalled local agent to sleeping without taking a Zone 1 snapshot")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return fmt.Errorf("usage: yoke agents wake <target> [--mode auto|resume|fresh] [--fresh] [--force-recover [--skip-snapshot]] [--json]")
		}
		if *skipSnapshot && !*forceRecover {
			return fmt.Errorf("--skip-snapshot requires --force-recover")
		}
		wakeMode := strings.ToLower(strings.TrimSpace(*mode))
		if *fresh {
			wakeMode = "fresh"
		}
		switch wakeMode {
		case "", "auto", "resume", "fresh", "rollover:summary":
		default:
			return fmt.Errorf("invalid --mode %q (expected auto|resume|fresh)", *mode)
		}
		res, err := cli.WakeAgent(ctx, strings.TrimSpace(pos[0]), orchestrator.WakeRequest{
			WakeMode:     wakeMode,
			ForceRecover: *forceRecover,
			SkipSnapshot: *skipSnapshot,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		if res.Status == "recovery_scheduled" {
			fmt.Printf("Scheduled crash recovery for agent %s (status=%s)\n", res.AgentID, res.Status)
			return nil
		}
		fmt.Printf("Woke agent %s (mode=%s inbox_item=%d status=%s)\n", res.AgentID, res.WakeMode, res.InboxItemID, res.Status)
		return nil

	case "interrupt":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"json": true})
		fs := flag.NewFlagSet("agents interrupt", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return fmt.Errorf("usage: yoke agents interrupt <target> [--json]")
		}
		target := strings.TrimSpace(pos[0])
		if err := cli.InterruptAgent(ctx, target, 0); err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(map[string]string{"status": "interrupted", "target": target}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Printf("Interrupted agent %s\n", sanitizeForTerminal(target))
		return nil

	case "logs":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"json": true, "compact": true})
		fs := flag.NewFlagSet("agents logs", flag.ContinueOnError)
		tail := fs.Int("tail", 25, "Number of recent entries to display")
		compact := fs.Bool("compact", false, "Use compact 1-line truncated previews")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return fmt.Errorf("usage: yoke agents logs <target> [--tail N] [--compact] [--json]")
		}
		logs, err := cli.GetAgentLogs(ctx, strings.TrimSpace(pos[0]), *tail)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(logs, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentLogsWithOptions(os.Stdout, logs, *compact)
		return nil

	case "diff":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"patch": true, "json": true})
		fs := flag.NewFlagSet("agents diff", flag.ContinueOnError)
		patchFlag := fs.Bool("patch", false, "Include read-only unified patch output")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		agentID := ""
		if len(pos) > 0 {
			agentID = strings.TrimSpace(pos[0])
		}
		if agentID == "" {
			return fmt.Errorf("usage: yoke agents diff <agent-id> [--patch] [--json]")
		}
		rep, err := cli.DiffAgentWorkspaceWithOptions(ctx, agentID, *patchFlag)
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
		ref := fs.String("ref", "", "Target git ref/branch name (default yoke/<agent-id>)")
		targetRef := fs.String("target-ref", "", "Alias for --ref")
		branch := fs.String("branch", "", "Alias for --ref")
		message := fs.String("message", "", "Commit message")
		shortMsg := fs.String("m", "", "Commit message (short flag)")
		format := fs.String("format", "", "Export format: branch|patch|bundle (default branch)")
		bundlePath := fs.String("bundle-path", "", "Output bundle path when --format bundle")
		authorName := fs.String("author-name", "", "Optional git commit author name")
		authorEmail := fs.String("author-email", "", "Optional git commit author email")
		allowHarnessConfig := fs.Bool("allow-harness-config", false, "Allow promoting executable harness config paths (hooks, MCP, plugins)")
		asJSON := fs.Bool("json", false, "Output JSON")
		agentID, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(agentID) == "" {
			return fmt.Errorf("usage: yoke agents promote <agent-id> [--ref BRANCH] [--message MSG] [--format branch|patch|bundle] [--allow-harness-config] [--json]")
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
			TargetRef:          finalRef,
			Format:             workspace.ExportFormat(strings.TrimSpace(*format)),
			BundlePath:         finalBundle,
			CommitMessage:      finalMsg,
			AuthorName:         *authorName,
			AuthorEmail:        *authorEmail,
			AllowHarnessConfig: *allowHarnessConfig,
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

	case "rewind":
		return runAgentsRewind(ctx, cli, args[1:], os.Stdout)

	case "attach":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"inline": true, "keep-awake": true})
		fs := flag.NewFlagSet("agents attach", flag.ContinueOnError)
		inline := fs.Bool("inline", false, "Use scrollback-preserving inline attach instead of full-screen TUI")
		keepAwake := fs.Bool("keep-awake", false, "Hold TTL heartbeat keep-awake lease while attached")
		sockFlag := fs.String("socket", "", "Connect directly to C5 API Unix socket path")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return fmt.Errorf("usage: yoke agents attach <target> [--inline] [--keep-awake] [--socket <path>]")
		}
		attachCli := cli
		if strings.TrimSpace(*sockFlag) != "" {
			attachCli = api.NewClient(strings.TrimSpace(*sockFlag))
		}
		return tui.RunManagedAgentAttach(ctx, attachCli, tui.ManagedAgentAttachOptions{
			Target:    strings.TrimSpace(pos[0]),
			Inline:    *inline,
			KeepAwake: *keepAwake,
			In:        os.Stdin,
			Out:       os.Stdout,
		})

	case "exec":
		return runAgentExec(ctx, cli, args[1:], os.Stdout, os.Stderr)

	case "shell":
		return runAgentShell(ctx, cli, args[1:], os.Stdin, os.Stdout, os.Stderr)

	case "open":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{})
		fs := flag.NewFlagSet("agents open", flag.ContinueOnError)
		ttlFlag := fs.Duration("ttl", 0, "Hold heartbeat TTL (default 30s)")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return fmt.Errorf("usage: yoke agents open <agent-id-or-name>")
		}
		target := strings.TrimSpace(pos[0])
		ttlSec := orchestrator.DefaultAgentHoldTTLSeconds
		if *ttlFlag > 0 {
			ttlSec = int(ttlFlag.Seconds())
			if ttlSec < 1 {
				ttlSec = 1
			}
		} else if rawEnv := strings.TrimSpace(os.Getenv("YOKE_HOLD_TTL")); rawEnv != "" {
			if d, perr := time.ParseDuration(rawEnv); perr == nil && d > 0 {
				ttlSec = int(d.Seconds())
				if ttlSec < 1 {
					ttlSec = 1
				}
			} else if n, nerr := strconv.Atoi(rawEnv); nerr == nil && n > 0 {
				ttlSec = n
			}
		}
		return runAgentOpen(ctx, cli, target, ttlSec)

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
			return fmt.Errorf("--harness is required (usage: yoke agents register --harness <name> [flags])")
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
			return fmt.Errorf("usage: yoke agents update <id> [--state ...] [--name ...] [--tmux ...] [--pid N] [--native-session ...] [--blocked] [--charter ...] [--json]")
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
		discardUnsnapshotted := fs.Bool("discard-unsnapshotted", false, "Force retire and destroy even if remote snapshot is pending/degraded (records work_lost)")
		asJSON := fs.Bool("json", false, "Output JSON")
		fs.Usage = func() {
			out := fs.Output()
			_, _ = fmt.Fprintln(out, "Usage: yoke agents retire <id> [--child-policy reject_if_active|cascade_retire|reparent_to_grandparent] [--discard-unsnapshotted] [--json]")
			_, _ = fmt.Fprintln(out, "Permanently retires an agent and purges its private workspace snapshot history (attached local git worktrees on disk are preserved; promote or export before retiring, or use `yoke sessions export --no-workspace` afterwards).")
			fs.PrintDefaults()
		}
		agentID, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(agentID) == "" {
			return fmt.Errorf("usage: yoke agents retire <id> [--child-policy reject_if_active|cascade_retire|reparent_to_grandparent] [--discard-unsnapshotted] [--json]")
		}
		agt, err := cli.RetireAgentWithOptions(ctx, agentID, store.RetireChildPolicy(*childPolicy), *discardUnsnapshotted)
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
			return fmt.Errorf("usage: yoke agents tree <agent-id> [--depth N] [--json]")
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

	case "inspect", "show":
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"json": true, "verbose": true, "v": true})
		fs := flag.NewFlagSet("agents inspect", flag.ContinueOnError)
		verbose := fs.Bool("verbose", false, "Show full internal IDs, full commit OIDs, and RFC3339 timestamps")
		verboseShort := fs.Bool("v", false, "Alias for --verbose")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		target := ""
		if len(pos) > 0 {
			target = strings.TrimSpace(pos[0])
		}
		if target == "" {
			return fmt.Errorf("usage: yoke agents inspect|show <id|ref> [--verbose] [--json]")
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
				var apiErr *api.APIError
				if errors.As(detailErr, &apiErr) && apiErr.StatusCode != http.StatusNotFound {
					return detailErr
				}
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
		writeAgentInspectWithOptions(os.Stdout, detail, agentInspectOptions{
			Verbose: *verbose || *verboseShort,
			Color:   shouldUseColor(os.Stdout),
		})
		return nil

	case "tag":
		if len(args) < 4 {
			return fmt.Errorf("usage: yoke agents tag <add|rm> <agent-id> <tag> [--context TEXT]")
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
			return fmt.Errorf("usage: yoke agents link <add|rm> <agent-id> ...")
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
				return fmt.Errorf("usage: yoke agents link rm <agent-id> <link-id>")
			}
			return cli.RemoveExternalLink(ctx, agentID, args[3])
		default:
			return fmt.Errorf("unknown link action %q (expected add|rm)", sub)
		}

	default:
		return fmt.Errorf("unknown agents subcommand %q (expected ls|spawn|send|steer|wake|interrupt|logs|diff|promote|rewind|attach|shell|exec|open|tree|inspect|show|register|update|retire|tag|link)", args[0])
	}
}

func firstNonEmptyCLI(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func stopChildProcess(cmd *exec.Cmd, waitDone <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if waitDone != nil {
		select {
		case <-waitDone:
			return
		case <-time.After(2 * time.Second):
		}
	} else {
		time.Sleep(300 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
}

func runAgentOpen(ctx context.Context, cli *api.Client, target string, ttlSec int) error {
	if ttlSec <= 0 {
		ttlSec = orchestrator.DefaultAgentHoldTTLSeconds
	}
	wrapPID := os.Getpid()
	wrapStart, _ := orchestrator.ReadProcStartTime(wrapPID)
	hold, err := cli.AcquireAgentHold(ctx, target, orchestrator.AcquireHoldRequest{
		WrapperPID:       wrapPID,
		WrapperStartTime: wrapStart,
		PIDNSInode:       orchestrator.CurrentPIDNamespace(),
		TTLSeconds:       ttlSec,
	})
	if err != nil {
		return err
	}

	var releaseOnce sync.Once
	var releaseErr error
	releaseHold := func() {
		releaseOnce.Do(func() {
			rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, releaseErr = cli.ReleaseAgentHold(rctx, hold.AgentID, hold.HoldID)
		})
	}
	defer releaseHold()

	claudeBin := strings.TrimSpace(os.Getenv("YOKE_CLAUDE_BIN"))
	if claudeBin == "" {
		claudeBin = "claude"
	}
	var cmdArgs []string
	if hold.Resume {
		cmdArgs = []string{"--resume", hold.NativeSessionID}
	} else {
		cmdArgs = []string{"--session-id", hold.NativeSessionID}
	}

	cmd := exec.Command(claudeBin, cmdArgs...)
	if strings.TrimSpace(hold.WorkDir) != "" {
		cmd.Dir = hold.WorkDir
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CLAUDECODE=") {
			continue
		}
		env = append(env, kv)
	}
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch %s: %w", claudeBin, err)
	}
	childPID := cmd.Process.Pid
	childStart, _ := orchestrator.ReadProcStartTime(childPID)

	// Synchronously register child_pid + child_start_time with daemon BEFORE entering the wait loop.
	// On registration failure, kill the child and exit non-zero so two writers can never coexist.
	hbInitCtx, hbInitCancel := context.WithTimeout(ctx, 5*time.Second)
	_, initErr := cli.HeartbeatAgentHold(hbInitCtx, hold.AgentID, hold.HoldID, childPID, childStart)
	hbInitCancel()
	if initErr != nil {
		stopChildProcess(cmd, nil)
		_ = cmd.Wait()
		return fmt.Errorf("register child pid %d for hold on %s: %w", childPID, hold.AgentID, initErr)
	}

	hbInterval := time.Duration(hold.TTLSeconds) * time.Second / 3
	if hbInterval < 500*time.Millisecond {
		hbInterval = 500 * time.Millisecond
	}
	if hbInterval > 10*time.Second {
		hbInterval = 10 * time.Second
	}

	waitDone := make(chan struct{})
	var waitErr error
	go func() {
		defer close(waitDone)
		waitErr = cmd.Wait()
	}()

	var (
		holdLostMu  sync.Mutex
		holdLostErr error
	)
	hbStop := make(chan struct{})
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hbStop:
				return
			case <-ticker.C:
				hctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, herr := cli.HeartbeatAgentHold(hctx, hold.AgentID, hold.HoldID, childPID, childStart)
				cancel()
				if herr != nil {
					var apiErr *api.APIError
					if errors.As(herr, &apiErr) && (apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusConflict) {
						fmt.Fprintf(os.Stderr, "\nyoke: WARNING: exclusive hold for agent %s was lost (%v); stopping %s (pid=%d) to prevent concurrent session writers\n",
							sanitizeForTerminal(hold.AgentID), herr, sanitizeForTerminal(claudeBin), childPID)
						holdLostMu.Lock()
						holdLostErr = fmt.Errorf("exclusive hold lost for agent %s: %w", hold.AgentID, herr)
						holdLostMu.Unlock()
						stopChildProcess(cmd, waitDone)
						return
					}
				}
			}
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	sigDone := make(chan struct{})
	go func() {
		defer close(sigDone)
		for {
			select {
			case <-hbStop:
				return
			case sig := <-sigCh:
				if sig == syscall.SIGTERM && cmd.Process != nil {
					_ = cmd.Process.Signal(syscall.SIGTERM)
				}
			}
		}
	}()

	<-waitDone
	close(hbStop)
	signal.Stop(sigCh)
	<-hbDone
	<-sigDone

	holdLostMu.Lock()
	lost := holdLostErr
	holdLostMu.Unlock()
	if lost != nil {
		// Hold was already gone on the server; skip release error masking and exit non-zero.
		releaseOnce.Do(func() {})
		return lost
	}

	releaseHold()
	if waitErr != nil {
		return waitErr
	}
	return releaseErr
}
