package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
)

func cmdSandboxes(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printSandboxesUsage(os.Stdout)
		return nil
	}
	switch args[0] {
	case "orphans", "orphan":
		return cmdSandboxesOrphans(args[1:])
	default:
		return fmt.Errorf("unknown sandboxes subcommand %q (expected: orphans)", args[0])
	}
}

func printSandboxesUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  yoke sandboxes orphans [--json]   List unreferenced remote sandboxes (read-only; never destroys)")
}

func cmdSandboxesOrphans(args []string) error {
	fs := flag.NewFlagSet("sandboxes orphans", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()
	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}
	rep, err := cli.ListOrphanSandboxes(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	writeOrphanSandboxesText(os.Stdout, rep)
	return nil
}

type doctorReport struct {
	Status  sessionmanager.ManagerStatus  `json:"status"`
	Orphans orchestrator.OrphanScanReport `json:"orphans"`
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()
	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}
	st, err := cli.Status(ctx)
	if err != nil {
		return err
	}
	rep, err := cli.ListOrphanSandboxes(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(doctorReport{Status: st, Orphans: rep}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	writeDoctorText(os.Stdout, st, rep)
	return nil
}

func formatOrphanAge(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	d := time.Duration(sec) * time.Second
	if d >= time.Hour {
		h := d / time.Hour
		m := (d % time.Hour) / time.Minute
		return fmt.Sprintf("%dh%dm", h, m)
	}
	if d >= time.Minute {
		m := d / time.Minute
		s := (d % time.Minute) / time.Second
		return fmt.Sprintf("%dm%ds", m, s)
	}
	return fmt.Sprintf("%ds", sec)
}

func writeOrphanSandboxesText(w io.Writer, rep orchestrator.OrphanScanReport) {
	if rep.GracePeriod != "" {
		fmt.Fprintf(w, "Orphan scan grace period: %s\n", sanitizeForTerminal(rep.GracePeriod))
	}
	if rep.LastScanAt != nil && !rep.LastScanAt.IsZero() {
		fmt.Fprintf(w, "Last leader scan:         %s (reaped=%d)\n", rep.LastScanAt.UTC().Format(time.RFC3339), rep.LastReaped)
	}
	if len(rep.Errors) > 0 {
		fmt.Fprintf(w, "Driver scan errors (%d):\n", len(rep.Errors))
		for _, e := range rep.Errors {
			fmt.Fprintf(w, "  %-16s error=%s\n", sanitizeForTerminal(e.DriverName), sanitizeForTerminal(e.Error))
		}
	}
	if len(rep.Orphans) == 0 {
		fmt.Fprintln(w, "No unreferenced remote sandboxes found.")
		return
	}
	fmt.Fprintf(w, "Unreferenced remote sandboxes (%d):\n", len(rep.Orphans))
	fmt.Fprintf(w, "  %-14s %-22s %-28s %-10s %-8s %-20s %s\n",
		"DRIVER", "SANDBOX ID", "REMOTE REF", "STATUS", "AGE", "RUN ID", "REASON")
	for _, o := range rep.Orphans {
		sbID := o.SandboxID
		if sbID == "" {
			sbID = "-"
		}
		runID := o.RunID
		if runID == "" {
			runID = "-"
		}
		fmt.Fprintf(w, "  %-14s %-22s %-28s %-10s %-8s %-20s %s\n",
			sanitizeForTerminal(o.DriverName),
			sanitizeForTerminal(sbID),
			sanitizeForTerminal(o.RemoteRef),
			sanitizeForTerminal(o.Status),
			formatOrphanAge(o.AgeSeconds),
			sanitizeForTerminal(runID),
			sanitizeForTerminal(o.Reason),
		)
	}
}

func writeDoctorText(w io.Writer, st sessionmanager.ManagerStatus, rep orchestrator.OrphanScanReport) {
	fmt.Fprintln(w, "yoke doctor")
	fmt.Fprintln(w, "-----------")
	writeStatusText(w, st)
	fmt.Fprintln(w)
	writeOrphanSandboxesText(w, rep)

	var issues []string
	localIso := strings.ToUpper(strings.TrimSpace(st.LocalIsolation))
	if localIso == "I1" || localIso == "I0" {
		fmt.Fprintf(w, "\nWARNING: local daemon default isolation is %s. At I1, agents run as the same OS user and can read daemon files directly; full isolation requires I2 (bwrap) or higher.\n", localIso)
		issues = append(issues, fmt.Sprintf("local isolation fallback to %s (requires I2+ for OS isolation)", localIso))
	}
	if iso := st.SandboxIsolation; iso != nil && iso.FailClosed {
		fmt.Fprintf(w, "\nWARNING: local I2 jail is %s; jailed launches are refused fail-closed (%s).\n", sanitizeForTerminal(iso.Summary), sanitizeForTerminal(iso.Reason))
		issues = append(issues, "local I2 jail "+iso.State+" (jailed launches refused fail-closed)")
	}
	if st.I1AgentCount > 0 {
		fmt.Fprintf(w, "\nWARNING: %d non-retired local agent(s) are running at I0/I1 (same OS user as daemon); full isolation requires I2 (bwrap) or higher.\n", st.I1AgentCount)
		issues = append(issues, fmt.Sprintf("%d agent(s) running at I0/I1", st.I1AgentCount))
	}
	for _, d := range st.SandboxDrivers {
		if d.State == "error" {
			issues = append(issues, fmt.Sprintf("driver %s in error state", sanitizeForTerminal(d.Name)))
		}
	}
	if len(st.ReapPendingEnvironments) > 0 {
		issues = append(issues, fmt.Sprintf("%d reap_pending environment(s)", len(st.ReapPendingEnvironments)))
	}
	if len(st.RemoteEnvironmentErrors) > 0 {
		issues = append(issues, fmt.Sprintf("%d remote environment error(s)", len(st.RemoteEnvironmentErrors)))
	}
	if st.WorkLostCount > 0 {
		issues = append(issues, fmt.Sprintf("%d work_lost notice(s)", st.WorkLostCount))
	}
	if len(rep.Orphans) > 0 {
		issues = append(issues, fmt.Sprintf("%d unreferenced remote sandbox(es)", len(rep.Orphans)))
	}
	if len(rep.Errors) > 0 {
		issues = append(issues, fmt.Sprintf("%d orphan scan driver error(s)", len(rep.Errors)))
	}
	fmt.Fprintln(w)
	if len(issues) == 0 {
		fmt.Fprintln(w, "Summary: OK (no issues detected)")
	} else {
		fmt.Fprintf(w, "Summary: %s\n", strings.Join(issues, "; "))
	}
}
