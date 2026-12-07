package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/store"
)

func writeAgentsTable(w io.Writer, agents []store.Agent) {
	fmt.Fprintf(w, "%-22s %-10s %-10s %-8s %-10s %s\n", "ID", "KIND", "STATE", "HARNESS", "COST", "NAME")
	for _, a := range agents {
		fmt.Fprintf(w, "%-22s %-10s %-10s %-8s $%-9.4f %s\n", a.ID, a.Kind, a.State, a.Harness, a.TotalCostUSD, a.Name)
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
	fmt.Fprintf(w, "Agent:   %s (%s)\n", d.Agent.ID, d.Agent.Name)
	fmt.Fprintf(w, "State:   %s  Kind: %s  Harness: %s  Cost: $%.4f\n", d.Agent.State, d.Agent.Kind, d.Agent.Harness, d.Agent.TotalCostUSD)
	if d.Agent.ActiveSessionID != "" {
		fmt.Fprintf(w, "Session: %s\n", d.Agent.ActiveSessionID)
	}
	if d.Mount != nil {
		fmt.Fprintf(w, "Mount:   ws=%s env=%s isolation=%s mode=%s\n", d.Mount.WorkspaceID, d.Mount.EnvironmentID, d.Mount.IsolationLevel, d.Mount.AccessMode)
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
			fmt.Fprintf(w, "  %s --[%s]--> %s\n", e.FromAgentID, e.EdgeType, e.ToAgentID)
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
		state := fs.String("state", "", "Filter by state (idle|active|paused|retired)")
		tag := fs.String("tag", "", "Filter by tag name")
		asJSON := fs.Bool("json", false, "Output JSON")
		if len(args) > 0 {
			if err := fs.Parse(args[1:]); err != nil {
				return err
			}
		}
		agents, err := cli.ListAgents(ctx, store.AgentFilter{
			State:          *state,
			Tag:            *tag,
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
	case "tree":
		fs := flag.NewFlagSet("agents tree", flag.ContinueOnError)
		depth := fs.Int("depth", 10, "Maximum tree depth")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: tawl agents tree <agent-id> [--depth N] [--json]")
		}
		tree, err := cli.GetAgentTree(ctx, fs.Arg(0), *depth)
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
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: tawl agents inspect <id|ref> [--json]")
		}
		target := fs.Arg(0)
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
		return fmt.Errorf("unknown agents subcommand %q (expected ls|tree|inspect|tag|link)", args[0])
	}
}
