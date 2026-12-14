package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/sessionbundle"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(v string) error {
	if s := strings.TrimSpace(v); s != "" {
		*m = append(*m, s)
	}
	return nil
}

func cmdSessionsExport(ctx context.Context, cli *api.Client, args []string) error {
	fs := flag.NewFlagSet("sessions export", flag.ContinueOnError)
	atTurn := fs.Int("at-turn", 0, "Cut at settled turn number N (default: last settled turn)")
	omitToolOutput := fs.Bool("omit-tool-output", false, "Replace all tool outputs with [omitted at export]")
	noWorkspace := fs.Bool("no-workspace", false, "Export transcript only without workspace.bundle")
	var includePaths multiStringFlag
	fs.Var(&includePaths, "include-path", "Explicitly allow exporting a .env-like workspace path (repeatable)")
	includeIgnored := fs.Bool("include-ignored", false, "Include .gitignore'd workspace files in workspace.bundle (still secret-scanned; excluded by default)")
	exporterName := fs.String("exporter-name", "", "Free-text exporter display name (not a principal)")
	outPath := fs.String("o", "", "Output path for .yokesession bundle")
	outLong := fs.String("output", "", "Alias for -o")
	confirmID := fs.String("confirm", "", "Confirm a previously staged export ID and write it to -o")
	preview := fs.Bool("preview", false, "Stage bundle and print scrub/workspace preview summary")
	yes := fs.Bool("yes", false, "Immediately confirm after preview and write bundle to -o")
	asJSON := fs.Bool("json", false, "Output JSON")

	boolFlags := map[string]bool{
		"omit-tool-output": true,
		"no-workspace":     true,
		"include-ignored":  true,
		"preview":          true,
		"yes":              true,
		"json":             true,
	}
	pos, flagArgs := splitPositionalAndFlags(args, boolFlags)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}

	dest := strings.TrimSpace(*outPath)
	if dest == "" {
		dest = strings.TrimSpace(*outLong)
	}

	// Mode 1: Confirm an already-staged export ID.
	if cid := strings.TrimSpace(*confirmID); cid != "" {
		if dest == "" {
			return errors.New("usage: yoke sessions export --confirm <staging-id> -o <file>")
		}
		return confirmAndWriteBundle(ctx, cli, cid, dest, *asJSON, os.Stdout)
	}

	// Mode 2: Stage an export for <session-id>, print preview summary, and only write -o if --yes.
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return errors.New("usage: yoke sessions export <id> [--at-turn N] [--omit-tool-output] [--no-workspace] [--include-path P] [--preview] [--yes] -o <file>\n   or: yoke sessions export --confirm <staging-id> -o <file>")
	}
	if *yes && dest == "" {
		return errors.New("-o <file> is required when passing --yes")
	}
	_ = *preview

	sessionID := strings.TrimSpace(pos[0])
	staged, err := cli.ExportSession(ctx, sessionID, sessionbundle.ExportRequest{
		AtTurn:              *atTurn,
		OmitToolOutput:      *omitToolOutput,
		NoWorkspace:         *noWorkspace,
		IncludePaths:        includePaths,
		IncludeIgnored:      *includeIgnored,
		ExporterDisplayName: *exporterName,
	})
	if err != nil {
		return err
	}

	if !*yes {
		if *asJSON {
			b, _ := json.MarshalIndent(staged, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeExportPreviewText(os.Stdout, staged, dest)
		return nil
	}

	if !*asJSON {
		writeExportPreviewText(os.Stdout, staged, dest)
		fmt.Fprintln(os.Stdout)
	}
	return confirmAndWriteBundle(ctx, cli, staged.StagingID, dest, *asJSON, os.Stdout)
}

func confirmAndWriteBundle(ctx context.Context, cli *api.Client, stagingID, dest string, asJSON bool, w io.Writer) error {
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	destDir := filepath.Dir(absDest)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	var (
		f       *os.File
		tmpPath string
	)
	for attempt := 0; attempt < 32; attempt++ {
		var rnd [12]byte
		if _, rerr := rand.Read(rnd[:]); rerr != nil {
			return rerr
		}
		cand := filepath.Join(destDir, ".yokesession-"+hex.EncodeToString(rnd[:])+".tmp")
		file, oerr := os.OpenFile(cand, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if oerr != nil {
			if errors.Is(oerr, os.ErrExist) {
				continue
			}
			return oerr
		}
		if cerr := file.Chmod(0o600); cerr != nil {
			_ = file.Close()
			_ = os.Remove(cand)
			return cerr
		}
		f = file
		tmpPath = cand
		break
	}
	if f == nil {
		return fmt.Errorf("failed to allocate exclusive temp output file in %q", destDir)
	}
	sha, written, cerr := cli.ConfirmExportSession(ctx, stagingID, f)
	if cerr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return cerr
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return serr
	}
	if clerr := f.Close(); clerr != nil {
		_ = os.Remove(tmpPath)
		return clerr
	}
	if rerr := os.Rename(tmpPath, absDest); rerr != nil {
		_ = os.Remove(tmpPath)
		return rerr
	}
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"staging_id":    stagingID,
			"output_path":   absDest,
			"bundle_sha256": sha,
			"bytes":         written,
		}, "", "  ")
		fmt.Fprintln(w, string(b))
		return nil
	}
	fmt.Fprintf(w, "Wrote session bundle to %s (%d bytes, sha256=%s)\n", sanitizeForTerminal(absDest), written, sanitizeForTerminal(sha))
	return nil
}

func writeExportPreviewText(w io.Writer, staged sessionbundle.StagedExportMeta, outPath string) {
	fmt.Fprintf(w, "Staged export: %s (session=%s, cut_turn=%d, expires=%s)\n",
		sanitizeForTerminal(staged.StagingID), sanitizeForTerminal(staged.SessionID), staged.Cut.TurnSeq, sanitizeForTerminal(staged.ExpiresAt))
	fmt.Fprintf(w, "Bundle size: %d bytes | sha256: %s\n", staged.BundleSize, sanitizeForTerminal(staged.BundleSHA256))
	sum := staged.ReportSummary
	fmt.Fprintf(w, "Redactions: %d total\n", sum.TotalRedactions)
	if len(sum.CountsByCategory) > 0 {
		cats := make([]string, 0, len(sum.CountsByCategory))
		for k := range sum.CountsByCategory {
			cats = append(cats, k)
		}
		sort.Strings(cats)
		for _, k := range cats {
			fmt.Fprintf(w, "  - %s: %d\n", sanitizeForTerminal(k), sum.CountsByCategory[k])
		}
	}
	if len(sum.RiskyCarriers) > 0 {
		fmt.Fprintln(w, "Top risky carriers:")
		for _, rc := range sum.RiskyCarriers {
			fmt.Fprintf(w, "  - %s [%s] (%d bytes, %d redactions)\n",
				sanitizeForTerminal(rc.Location), sanitizeForTerminal(strings.Join(rc.Reasons, ",")), rc.SizeBytes, rc.Redactions)
		}
	}
	if sum.WorkspaceIncluded {
		fmt.Fprintf(w, "Workspace: %d file(s), %d bytes (bundle)\n", sum.WorkspaceFileCount, sum.WorkspaceBytes)
		if sum.WorkspaceIncludeIgnored {
			fmt.Fprintln(w, "  ignored files: INCLUDED (--include-ignored)")
		} else if sum.WorkspaceIgnoredExcluded > 0 {
			fmt.Fprintf(w, "  ignored files: %d ignored file(s) excluded (pass --include-ignored to include)\n", sum.WorkspaceIgnoredExcluded)
			ignLimit := len(sum.WorkspaceIgnoredFiles)
			if ignLimit > 20 {
				ignLimit = 20
			}
			for _, fp := range sum.WorkspaceIgnoredFiles[:ignLimit] {
				fmt.Fprintf(w, "    excluded: %s\n", sanitizeForTerminal(fp))
			}
			if len(sum.WorkspaceIgnoredFiles) > ignLimit {
				fmt.Fprintf(w, "    ... and %d more excluded file(s)\n", len(sum.WorkspaceIgnoredFiles)-ignLimit)
			}
		}
		if len(sum.WorkspaceSecretHits) > 0 {
			fmt.Fprintln(w, "  workspace secret hits:")
			for _, hit := range sum.WorkspaceSecretHits {
				fmt.Fprintf(w, "    - %s (%s)\n", sanitizeForTerminal(hit.Path), sanitizeForTerminal(hit.Category))
			}
		}
		limit := len(sum.WorkspaceFiles)
		if limit > 25 {
			limit = 25
		}
		for _, fp := range sum.WorkspaceFiles[:limit] {
			fmt.Fprintf(w, "  - %s\n", sanitizeForTerminal(fp))
		}
		if len(sum.WorkspaceFiles) > limit {
			fmt.Fprintf(w, "  ... and %d more file(s)\n", len(sum.WorkspaceFiles)-limit)
		}
	} else {
		fmt.Fprintln(w, "Workspace: omitted (--no-workspace)")
	}
	target := outPath
	if target == "" {
		target = staged.SessionID + ".yokesession"
	}
	fmt.Fprintf(w, "\nNothing written to disk yet. Confirm with:\n  yoke sessions export --confirm %s -o %s\n",
		sanitizeForTerminal(staged.StagingID), sanitizeForTerminal(target))
}

func cmdSessionsImport(ctx context.Context, cli *api.Client, args []string) error {
	fs := flag.NewFlagSet("sessions import", flag.ContinueOnError)
	repo := fs.String("repo", "", "Existing local git repository to fetch workspace into (creates isolated worktree)")
	newRepo := fs.String("new-repo", "", "Directory to initialize as a fresh git repository for the imported workspace")
	specRef := fs.String("spec", "", "Local AgentSpec ref to bind (recommended)")
	acceptBundled := fs.String("accept-bundled-spec", "", "Adopt bundled spec.toml by passing the exact bundled_pin shown in the compiled policy diff")
	name := fs.String("name", "", "Title for the imported session")
	asJSON := fs.Bool("json", false, "Output JSON")

	boolFlags := map[string]bool{
		"json": true,
	}
	pos, flagArgs := splitPositionalAndFlags(args, boolFlags)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return errors.New("usage: yoke sessions import <file> [--repo <path> | --new-repo <dir>] [--spec <local-spec> | --accept-bundled-spec=<bundled_pin>] [--name <title>]")
	}

	repoVal := strings.TrimSpace(*repo)
	if repoVal != "" {
		if abs, aerr := filepath.Abs(repoVal); aerr == nil {
			repoVal = abs
		}
	}
	newRepoVal := strings.TrimSpace(*newRepo)
	if newRepoVal != "" {
		if abs, aerr := filepath.Abs(newRepoVal); aerr == nil {
			newRepoVal = abs
		}
	}

	res, err := cli.ImportSession(ctx, strings.TrimSpace(pos[0]), sessionbundle.ImportRequest{
		RepoPath:          repoVal,
		NewRepoDir:        newRepoVal,
		SpecRef:           strings.TrimSpace(*specRef),
		AcceptBundledSpec: strings.TrimSpace(*acceptBundled),
		Name:              strings.TrimSpace(*name),
	})
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	fmt.Fprintf(os.Stdout, "Imported session: %s\n", sanitizeForTerminal(res.SessionID))
	if res.WorkspacePath != "" {
		fmt.Fprintf(os.Stdout, "  workspace : %s\n", sanitizeForTerminal(res.WorkspacePath))
	}
	if res.WorkspaceRef != "" {
		fmt.Fprintf(os.Stdout, "  git ref   : %s\n", sanitizeForTerminal(res.WorkspaceRef))
	}
	if res.SpecPin != "" {
		fmt.Fprintf(os.Stdout, "  spec_pin  : %s\n", sanitizeForTerminal(res.SpecPin))
	}
	if res.SpecDiff != nil {
		fmt.Fprint(os.Stdout, sanitizeForTerminal(res.SpecDiff.FormatText()))
	}
	for _, warn := range res.Warnings {
		fmt.Fprintf(os.Stdout, "  warning   : %s\n", sanitizeForTerminal(warn))
	}
	return nil
}
