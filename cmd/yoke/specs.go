package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/spec"
)

func writeSpecsTable(w io.Writer, specs []spec.IndexedSpec) {
	fmt.Fprintf(w, "%-16s %-14s %-8s %-6s %-5s %-6s %-32s %s\n",
		"NAME", "HASH", "SOURCE", "DIRTY", "ISO", "SPAWN", "HARNESSES", "DESCRIPTION")
	for _, s := range specs {
		dirty := "no"
		if s.Dirty {
			dirty = "yes"
		}
		spawn := "no"
		if s.Spec.Execution.MaySpawn {
			spawn = "yes"
		}
		iso := s.Spec.Execution.MinIsolation
		if iso == "" {
			iso = "-"
		}
		harnesses := strings.Join(s.Spec.Execution.Harnesses, ",")
		if harnesses == "" {
			harnesses = "*"
		}
		fmt.Fprintf(w, "%-16s %-14s %-8s %-6s %-5s %-6s %-32s %s\n",
			s.Name, s.Hash, s.Source, dirty, iso, spawn, harnesses, s.Spec.Metadata.Description)
	}
}

func writeSpecsTableVerbose(w io.Writer, specs []spec.IndexedSpec) {
	fmt.Fprintf(w, "%-16s %-14s %-8s %-6s %-16s %-5s %-6s %-32s %s\n",
		"NAME", "HASH", "SOURCE", "DIRTY", "DIRTY_REASON", "ISO", "SPAWN", "HARNESSES", "PATH")
	for _, s := range specs {
		dirty := "no"
		if s.Dirty {
			dirty = "yes"
		}
		reason := string(s.DirtyReason)
		if reason == "" {
			reason = "-"
		}
		spawn := "no"
		if s.Spec.Execution.MaySpawn {
			spawn = "yes"
		}
		iso := s.Spec.Execution.MinIsolation
		if iso == "" {
			iso = "-"
		}
		harnesses := strings.Join(s.Spec.Execution.Harnesses, ",")
		if harnesses == "" {
			harnesses = "*"
		}
		path := s.Path
		if path == "" {
			path = "-"
		}
		fmt.Fprintf(w, "%-16s %-14s %-8s %-6s %-16s %-5s %-6s %-32s %s\n",
			s.Name, s.Hash, s.Source, dirty, reason, iso, spawn, harnesses, path)
	}
}

func writeSpecInspect(w io.Writer, s spec.IndexedSpec) {
	fmt.Fprintf(w, "Ref:         %s\n", s.Ref)
	fmt.Fprintf(w, "Name:        %s\n", s.Name)
	fmt.Fprintf(w, "Hash:        %s\n", s.Hash)
	fmt.Fprintf(w, "Source:      %s", s.Source)
	if s.Path != "" {
		fmt.Fprintf(w, " (%s)", s.Path)
	}
	fmt.Fprintln(w)
	if s.Dirty && s.DirtyReason != "" {
		fmt.Fprintf(w, "Dirty:       %v (%s)\n", s.Dirty, s.DirtyReason)
	} else {
		fmt.Fprintf(w, "Dirty:       %v\n", s.Dirty)
	}
	if s.Spec.Metadata.Description != "" {
		fmt.Fprintf(w, "Description: %s\n", s.Spec.Metadata.Description)
	}
	ex := s.Spec.Execution
	fmt.Fprintf(w, "Execution:   harnesses=[%s] model=%s min_isolation=%s may_spawn=%v max_depth=%d\n",
		strings.Join(ex.Harnesses, ","), ex.DefaultModel, ex.MinIsolation, ex.MaySpawn, ex.MaxDepth)
	if ex.ContextPolicy.CompactAt != "" || ex.ContextPolicy.ReportCapBytes > 0 || ex.ContextPolicy.OutputCapShellBytes > 0 {
		fmt.Fprintf(w, "Context:     compact_at=%s keep_tail=%s memory_flush=%v report_cap_bytes=%d output_cap_shell_bytes=%d cache_ttl=%s\n",
			ex.ContextPolicy.CompactAt, ex.ContextPolicy.KeepTail, ex.ContextPolicy.MemoryFlush,
			ex.ContextPolicy.ReportCapBytes, ex.ContextPolicy.OutputCapShellBytes, ex.ContextPolicy.CacheTTL)
	}
	if len(ex.WorkspacePolicy.RWPaths) > 0 || len(ex.WorkspacePolicy.ROPaths) > 0 || len(ex.WorkspacePolicy.DeniedPaths) > 0 {
		fmt.Fprintf(w, "Workspace:   rw=[%s] ro=[%s] denied=[%s]\n",
			strings.Join(ex.WorkspacePolicy.RWPaths, ","),
			strings.Join(ex.WorkspacePolicy.ROPaths, ","),
			strings.Join(ex.WorkspacePolicy.DeniedPaths, ","))
	}
	if len(s.Spec.ContextRecipe) > 0 {
		parts := make([]string, len(s.Spec.ContextRecipe))
		for i, c := range s.Spec.ContextRecipe {
			if c.InheritPaths {
				parts[i] = c.Source + "(inherit)"
			} else {
				parts[i] = c.Source
			}
		}
		fmt.Fprintf(w, "Recipe:      %s\n", strings.Join(parts, " -> "))
	}
	p := s.Spec.Payload
	fmt.Fprintf(w, "Payload:     permission_mode=%s trimmed=%v allow=[%s] deny=[%s] mcp=[%s]\n",
		p.PermissionMode, p.Trimmed,
		strings.Join(p.Tools.Allow, ","),
		strings.Join(p.Tools.Deny, ","),
		strings.Join(p.MCPServers, ","))
}

func writeCompiledPolicy(w io.Writer, cp spec.CompiledPolicy) {
	fmt.Fprintf(w, "SpecRef:   %s\n", cp.SpecRef)
	fmt.Fprintf(w, "Harness:   %s\n", cp.HarnessID)
	fmt.Fprintf(w, "Dirty:     %v\n", cp.Dirty)
	for _, warn := range cp.Warnings {
		fmt.Fprintf(w, "Warning:   %s\n", warn)
	}
	p := cp.Profile
	fmt.Fprintf(w, "Profile:   model=%s permission_mode=%s trimmed=%v report_cap_bytes=%d\n",
		p.Model, p.PermissionMode, p.Trimmed, p.ReportCapBytes)
	if len(p.AllowedTools) > 0 {
		fmt.Fprintf(w, "  Allow:   %s\n", strings.Join(p.AllowedTools, ", "))
	}
	if len(p.DisallowedTools) > 0 {
		fmt.Fprintf(w, "  Deny:    %s\n", strings.Join(p.DisallowedTools, ", "))
	}
	if p.MCPConfigJSON != "" {
		fmt.Fprintf(w, "  MCP:     %s\n", p.MCPConfigJSON)
	}
	if p.SettingsJSON != "" {
		fmt.Fprintf(w, "  Settings: %s\n", p.SettingsJSON)
	}
	fmt.Fprintf(w, "Gaps (%d):\n", len(cp.Gaps))
	for _, g := range cp.Gaps {
		sec := ""
		if g.SecurityRelevant {
			sec = " [SECURITY]"
		}
		fmt.Fprintf(w, "  - %s (%s, requested=%s)%s: %s\n", g.Knob, g.Level, g.Requested, sec, g.Message)
	}
	fmt.Fprintf(w, "Events:    %d C6 harness event(s)\n", len(cp.Events))
}

func cmdSpecs(args []string) error {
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
		fs := flag.NewFlagSet("specs ls", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		verbose := fs.Bool("verbose", false, "Show dirty reason and file path")
		verboseShort := fs.Bool("v", false, "Alias for --verbose")
		if len(args) > 0 {
			if err := fs.Parse(args[1:]); err != nil {
				return err
			}
		}
		specs, err := cli.ListSpecs(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(specs, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		if *verbose || *verboseShort {
			writeSpecsTableVerbose(os.Stdout, specs)
		} else {
			writeSpecsTable(os.Stdout, specs)
		}
		return nil
	}

	switch args[0] {
	case "inspect", "get", "show":
		fs := flag.NewFlagSet("specs inspect", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		ref, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(ref) == "" {
			return fmt.Errorf("usage: yoke specs inspect <ref> [--json]")
		}
		sp, err := cli.GetSpec(ctx, ref)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(sp, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeSpecInspect(os.Stdout, sp)
		return nil

	case "compile":
		fs := flag.NewFlagSet("specs compile", flag.ContinueOnError)
		harness := fs.String("harness", "", "Target harness ID (required, e.g. claude-code|opencode|yoke-native)")
		remote := fs.Bool("remote", false, "Compile for remote placement (rejects dirty specs)")
		idle := fs.Bool("idle", true, "Whether agent is idle (required for bounded tool/MCP overrides)")
		strictSec := fs.Bool("strict-security", false, "Fail closed on security-relevant policy gaps unless --allow-advisory")
		allowAdv := fs.Bool("allow-advisory", false, "Accept advisory security policy gaps under --strict-security")
		var addTools stringSliceFlag
		var addDenyTools stringSliceFlag
		var addMCPs stringSliceFlag
		fs.Var(&addTools, "add-tool", "Add allowed tool via bounded override (repeatable)")
		fs.Var(&addDenyTools, "add-deny-tool", "Add denied tool via bounded override (repeatable)")
		fs.Var(&addMCPs, "add-mcp", "Add MCP server via bounded override (repeatable)")
		asJSON := fs.Bool("json", false, "Output JSON")

		ref, err := parsePositionalAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if strings.TrimSpace(ref) == "" || strings.TrimSpace(*harness) == "" {
			return fmt.Errorf("usage: yoke specs compile <ref> --harness <id> [--remote] [--idle=true|false] [--strict-security] [--allow-advisory] [--add-tool ...] [--add-deny-tool ...] [--add-mcp ...] [--json]")
		}
		compiled, err := cli.CompileSpec(ctx, spec.CompileRequest{
			SpecRef:        ref,
			Harness:        *harness,
			Remote:         *remote,
			AgentIdle:      *idle,
			StrictSecurity: *strictSec,
			AllowAdvisory:  *allowAdv,
			Overrides: spec.BoundedOverrides{
				AddAllowTools: addTools,
				AddDenyTools:  addDenyTools,
				AddMCPServers: addMCPs,
			},
		})
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(compiled, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeCompiledPolicy(os.Stdout, compiled)
		return nil

	default:
		return fmt.Errorf("unknown specs subcommand %q (expected ls|inspect|compile)", args[0])
	}
}
