package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/store"
)

func writeApprovalsTable(w io.Writer, approvals []store.Approval) {
	fmt.Fprintf(w, "%-16s %-18s %-10s %-10s %-24s %s\n", "NONCE", "AGENT", "KIND", "STATUS", "EXPIRES", "SUMMARY")
	for _, a := range approvals {
		nonceShort := a.Nonce
		if len(nonceShort) > 14 {
			nonceShort = nonceShort[:14]
		}
		status := "open"
		if a.ResolvedAt != "" {
			status = a.Decision
			if status == "" {
				status = "resolved"
			}
		}
		exp := a.ExpiresAt
		if len(exp) > 19 {
			exp = exp[:19] + "Z"
		}
		fmt.Fprintf(w, "%-16s %-18s %-10s %-10s %-24s %s\n", nonceShort, a.AgentID, a.Kind, status, exp, a.Summary)
	}
}

func writeApprovalResolved(w io.Writer, a store.Approval) {
	fmt.Fprintf(w, "Resolved approval %s: agent=%s kind=%s decision=%s", a.Nonce, a.AgentID, a.Kind, a.Decision)
	if a.ApproverID != "" {
		fmt.Fprintf(w, " approver=%s", a.ApproverID)
	}
	fmt.Fprintln(w)
}

func cmdApprovals(args []string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()
	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}
	return runApprovalsWithClient(ctx, cli, args, os.Stdout)
}

func runApprovalsWithClient(ctx context.Context, cli *api.Client, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "ls" || args[0] == "list" {
		fs := flag.NewFlagSet("approvals ls", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		agentID := fs.String("agent", "", "Filter by agent ID")
		showAll := fs.Bool("all", false, "Include resolved approvals")
		asJSON := fs.Bool("json", false, "Output JSON")
		parseArgs := args
		if len(args) > 0 && (args[0] == "ls" || args[0] == "list") {
			parseArgs = args[1:]
		}
		if err := fs.Parse(parseArgs); err != nil {
			return err
		}
		list, err := cli.ListApprovals(ctx, *agentID, *showAll)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(list, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeApprovalsTable(out, list)
		return nil
	}

	switch args[0] {
	case "resolve":
		fs := flag.NewFlagSet("approvals resolve", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		decision := fs.String("decision", "", "Approval decision (allow|deny|reply)")
		text := fs.String("text", "", "Optional reply text or denial reason")
		approver := fs.String("approver", "", "Approver identity")
		asJSON := fs.Bool("json", false, "Output JSON")
		nonce, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		nonce = strings.TrimSpace(nonce)
		dec := strings.ToLower(strings.TrimSpace(*decision))
		if nonce == "" || (dec != "allow" && dec != "deny" && dec != "reply") {
			return fmt.Errorf("usage: tawl approvals resolve <nonce> --decision allow|deny|reply [--text \"...\"] [--approver \"...\"] [--json]")
		}
		app, err := cli.ResolveApproval(ctx, nonce, api.ResolveApprovalRequest{
			Decision:   dec,
			ApproverID: strings.TrimSpace(*approver),
			Text:       *text,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(app, "", "  ")
			fmt.Fprintln(out, string(b))
			return nil
		}
		writeApprovalResolved(out, app)
		return nil

	default:
		return fmt.Errorf("unknown approvals subcommand %q (expected ls|resolve)", args[0])
	}
}
