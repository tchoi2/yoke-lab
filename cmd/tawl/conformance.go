package main

import (
	"context"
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
	"github.com/tchoi2/tawl/internal/conformance/replaymodel"
)

func cmdConformance(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runConformanceCommand(ctx, args, os.Stdout)
}

func runConformanceCommand(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: tawl conformance run [--harness all|tawl-native,claude-code,opencode] [--mode replay|record|live] [--format table|markdown|json] [--out <path>] [--fake-claude <bin>] [--fake-opencode <bin>] [--real-harnesses] [--upstream <url>] [--cassette-dir <dir>]")
	}
	if args[0] != "run" {
		return fmt.Errorf("unknown conformance subcommand %q (expected: run)", args[0])
	}

	fs := flag.NewFlagSet("conformance run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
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

	var rendered string
	switch format {
	case "table":
		rendered = conformance.FormatTable(rep)
	case "markdown", "md":
		rendered = conformance.FormatMarkdown(rep)
	case "json":
		rendered, err = conformance.FormatJSON(rep)
		if err != nil {
			return err
		}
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

	if rep.TotalFail > 0 {
		return fmt.Errorf("conformance suite failed: %d FAIL (%d PASS, %d GAP, %d SKIP)", rep.TotalFail, rep.TotalPass, rep.TotalGap, rep.TotalSkip)
	}
	return nil
}
