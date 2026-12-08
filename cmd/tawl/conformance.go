package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tchoi2/tawl/internal/conformance"
	"github.com/tchoi2/tawl/internal/conformance/jail"
	"github.com/tchoi2/tawl/internal/conformance/replaymodel"
	"github.com/tchoi2/tawl/internal/sandbox"
	"github.com/tchoi2/tawl/internal/sandbox/bwrap"
)

func cmdConformance(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runConformanceCommand(ctx, args, os.Stdout)
}

func resolveSandboxProvider(name string) (sandbox.Provider, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "none":
		return sandbox.NewNoneProvider(), nil
	case "bwrap":
		return bwrap.NewProvider(), nil
	default:
		return nil, fmt.Errorf("unknown --sandbox %q (supported: none, bwrap)", name)
	}
}

func runConformanceCommand(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: tawl conformance run [--tier harness|jail|all] [--sandbox none|bwrap] [--properties P1,P2,...] [--harness all|tawl-native,claude-code,opencode] [--mode replay|record|live] [--format table|markdown|json] [--out <path>] [--fake-claude <bin>] [--fake-opencode <bin>] [--real-harnesses] [--upstream <url>] [--cassette-dir <dir>]")
	}
	if args[0] != "run" {
		return fmt.Errorf("unknown conformance subcommand %q (expected: run)", args[0])
	}

	fs := flag.NewFlagSet("conformance run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tierFlag := fs.String("tier", "harness", "Conformance tier to run: harness|jail|all")
	sandboxFlag := fs.String("sandbox", "none", "Sandbox backend for jail tier: none|bwrap")
	propertiesFlag := fs.String("properties", "", "Optional comma-separated jail properties filter (e.g. P1,P8,P10)")
	harnessFlag := fs.String("harness", "all", "Harnesses to run: all or comma-separated (tawl-native,claude-code,opencode)")
	modeFlag := fs.String("mode", string(replaymodel.ModeReplay), "Model server mode: replay|record|live")
	formatFlag := fs.String("format", "table", "Output format: table|markdown|json")
	outPath := fs.String("out", "", "Optional output file path to write rendered report")
	fakeClaude := fs.String("fake-claude", "", "Path to deterministic fake-claude binary for replay mode")
	fakeOpenCode := fs.String("fake-opencode", "", "Path to deterministic fake-opencode binary for replay mode")
	realHarnesses := fs.Bool("real-harnesses", false, "Use real installed claude/opencode binaries against replaymodel in replay mode")
	upstreamURL := fs.String("upstream", "", "Upstream provider URL for record or live mode")
	cassetteDir := fs.String("cassette-dir", "", "Directory for loading/recording scrubbed HTTP cassettes")
	timeoutFlag := fs.Duration("timeout", 180*time.Second, "Overall suite timeout")

	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	tier := strings.ToLower(strings.TrimSpace(*tierFlag))
	switch tier {
	case "harness", "jail", "all":
	default:
		return fmt.Errorf("invalid --tier %q (expected harness|jail|all)", *tierFlag)
	}

	mode := replaymodel.Mode(strings.ToLower(strings.TrimSpace(*modeFlag)))
	switch mode {
	case replaymodel.ModeReplay, replaymodel.ModeRecord, replaymodel.ModeLive:
	default:
		return fmt.Errorf("invalid --mode %q (expected replay|record|live)", *modeFlag)
	}

	format := strings.ToLower(strings.TrimSpace(*formatFlag))
	switch format {
	case "table", "markdown", "md", "json":
	default:
		return fmt.Errorf("invalid --format %q (expected table|markdown|json)", *formatFlag)
	}

	var prov sandbox.Provider
	if tier == "jail" || tier == "all" {
		var err error
		prov, err = resolveSandboxProvider(*sandboxFlag)
		if err != nil {
			return err
		}
	}

	var propFilter []string
	if pf := strings.TrimSpace(*propertiesFlag); pf != "" {
		propFilter = []string{pf}
	}

	var (
		harnessRep *conformance.SuiteReport
		jailRep    *jail.Report
	)

	if tier == "harness" || tier == "all" {
		cfg := conformance.RunConfig{
			Harnesses:       []string{*harnessFlag},
			Mode:            mode,
			FakeClaudeBin:   strings.TrimSpace(*fakeClaude),
			FakeOpenCodeBin: strings.TrimSpace(*fakeOpenCode),
			RealHarnesses:   *realHarnesses,
			UpstreamURL:     strings.TrimSpace(*upstreamURL),
			CassetteDir:     strings.TrimSpace(*cassetteDir),
			Timeout:         *timeoutFlag,
		}
		rep, err := conformance.Run(ctx, cfg)
		if err != nil {
			return err
		}
		harnessRep = &rep
	}

	if tier == "jail" || tier == "all" {
		jrep, err := jail.Run(ctx, jail.RunConfig{
			Provider:   prov,
			Properties: propFilter,
			Timeout:    *timeoutFlag,
		})
		if err != nil {
			return err
		}
		jailRep = &jrep
	}

	rendered, err := renderConformanceOutput(tier, format, harnessRep, jailRep)
	if err != nil {
		return err
	}

	if p := strings.TrimSpace(*outPath); p != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
		if err := os.WriteFile(p, []byte(rendered), 0o644); err != nil {
			return fmt.Errorf("write conformance report %q: %w", p, err)
		}
	}

	if stdout != nil {
		_, _ = io.WriteString(stdout, rendered)
	}

	if harnessRep != nil && harnessRep.TotalFail > 0 {
		return fmt.Errorf("conformance harness tier failed: %d FAIL (%d PASS, %d GAP, %d SKIP)",
			harnessRep.TotalFail, harnessRep.TotalPass, harnessRep.TotalGap, harnessRep.TotalSkip)
	}
	if jailRep != nil && (jailRep.TotalFail > 0 || jailRep.TotalInvalid > 0) {
		return fmt.Errorf("conformance jail tier failed: %d FAIL, %d INVALID (%d PASS, %d GAP)",
			jailRep.TotalFail, jailRep.TotalInvalid, jailRep.TotalPass, jailRep.TotalGap)
	}
	return nil
}

func renderConformanceOutput(tier, format string, harnessRep *conformance.SuiteReport, jailRep *jail.Report) (string, error) {
	switch tier {
	case "harness":
		switch format {
		case "table":
			return conformance.FormatTable(*harnessRep), nil
		case "markdown", "md":
			return conformance.FormatMarkdown(*harnessRep), nil
		case "json":
			return conformance.FormatJSON(*harnessRep)
		}
	case "jail":
		switch format {
		case "table":
			return jail.FormatTable(*jailRep), nil
		case "markdown", "md":
			return jail.FormatMarkdown(*jailRep), nil
		case "json":
			return jail.FormatJSON(*jailRep)
		}
	case "all":
		switch format {
		case "table":
			return conformance.FormatTable(*harnessRep) + "\n" + jail.FormatTable(*jailRep), nil
		case "markdown", "md":
			return conformance.FormatMarkdown(*harnessRep) + "\n---\n\n" + jail.FormatMarkdown(*jailRep), nil
		case "json":
			combined := struct {
				SchemaVersion string                   `json:"schema_version"`
				Harness       *conformance.SuiteReport `json:"harness"`
				Jail          *jail.Report             `json:"jail"`
			}{
				SchemaVersion: "conformance-all/v1",
				Harness:       harnessRep,
				Jail:          jailRep,
			}
			b, err := json.MarshalIndent(combined, "", "  ")
			if err != nil {
				return "", err
			}
			return string(b) + "\n", nil
		}
	}
	return "", fmt.Errorf("unsupported tier/format combination %q/%q", tier, format)
}
