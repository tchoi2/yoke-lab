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

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
)

func cmdHook(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: yoke hook <wt-post-create|wt-pre-remove> ...")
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

	switch args[0] {
	case "wt-post-create":
		return runHookWTPostCreate(ctx, cfg, cli, args[1:])
	case "wt-pre-remove":
		return runHookWTPreRemove(ctx, cli, args[1:])
	default:
		return fmt.Errorf("unknown hook subcommand %q (expected wt-post-create|wt-pre-remove)", args[0])
	}
}

func runHookWTPostCreate(ctx context.Context, cfg config.Config, cli *api.Client, args []string) error {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"window": true,
		"focus":  true,
		"remote": true,
		"json":   true,
	})
	fs := flag.NewFlagSet("hook wt-post-create", flag.ContinueOnError)
	spawnSpec := fs.String("spawn", "", "Optional agent spec reference to spawn (or reuse) for this worktree")
	windowFlag := fs.Bool("window", false, "Open (or reuse) a tmux window running 'yoke attach <id>'")
	tmuxSession := fs.String("tmux-session", "", "Target tmux session name for --window (default: current session inside tmux)")
	focusFlag := fs.Bool("focus", false, "Focus the tmux window opened by --window (default: detached)")
	remoteFlag := fs.Bool("remote", false, "Place spawned agent in a remote sandbox using [sandbox] defaults")
	driver := fs.String("driver", "", "Remote sandbox driver name from [[sandbox.drivers]]")
	egressProfile := fs.String("egress-profile", "", "Named egress profile for remote sandbox")
	repoRef := fs.String("repo-ref", "", "Git ref to hydrate in remote workspace (default HEAD)")
	name := fs.String("name", "", "Display name for spawned agent (defaults to worktree directory basename)")
	kind := fs.String("kind", "", "Agent kind")
	harness := fs.String("harness", "", "Harness name (e.g. yoke-native)")
	isolation := fs.String("isolation", "", "Isolation level (I1|I2|I3|I4)")
	prompt := fs.String("prompt", "", "Optional initial founding task prompt")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return fmt.Errorf("usage: yoke hook wt-post-create <worktree-path> [--spawn <spec>] [--window] [--tmux-session S] [--focus] [--remote] [--json]")
	}

	wtPath := strings.TrimSpace(pos[0])
	if absWT, aerr := filepath.Abs(wtPath); aerr == nil {
		wtPath = absWT
	}

	targetSpec := strings.TrimSpace(*spawnSpec)
	targetDriver := strings.TrimSpace(*driver)
	if *remoteFlag {
		if targetDriver == "" {
			targetDriver = strings.TrimSpace(cfg.Sandbox.DefaultDriver)
		}
		if targetSpec == "" {
			targetSpec = strings.TrimSpace(cfg.Sandbox.DefaultSpec)
		}
	}

	res, err := cli.HookWTPostCreate(ctx, orchestrator.WTPostCreateRequest{
		WorktreePath:  wtPath,
		SpawnSpec:     targetSpec,
		Name:          strings.TrimSpace(*name),
		Kind:          strings.TrimSpace(*kind),
		Harness:       strings.TrimSpace(*harness),
		Isolation:     strings.TrimSpace(*isolation),
		Remote:        *remoteFlag,
		DriverName:    targetDriver,
		EgressProfile: strings.TrimSpace(*egressProfile),
		RepoRef:       strings.TrimSpace(*repoRef),
		Prompt:        strings.TrimSpace(*prompt),
	})
	if err != nil {
		return err
	}

	if res.DirtyNotice != "" {
		fmt.Fprintf(os.Stderr, "Notice: %s\n", sanitizeForTerminal(res.DirtyNotice))
	}

	var winRes *tmuxWindowResult
	if *windowFlag {
		if res.Agent == nil {
			return fmt.Errorf("--window requires --spawn <spec> or an existing non-retired agent bound to %s", res.WorktreePath)
		}
		opened, werr := openAgentTmuxWindow(ctx, tmuxWindowOptions{
			AgentID:     res.Agent.Agent.ID,
			AgentName:   res.Agent.Agent.Name,
			WorkDir:     res.WorktreePath,
			SessionName: strings.TrimSpace(*tmuxSession),
			Focus:       *focusFlag,
			Idempotent:  true,
			SocketPath:  cfg.SocketPath,
			ServerURL:   cfg.Server,
			DataDir:     cfg.DataDir,
			AuthToken:   cfg.AuthToken,
		})
		if werr != nil {
			return fmt.Errorf("agent %s ready, but failed to open tmux window: %w", res.Agent.Agent.ID, werr)
		}
		winRes = &opened
		if opened.OutsideTmux && !*asJSON {
			fmt.Fprintln(os.Stderr, opened.AttachCommand)
		}
	}

	if *asJSON {
		out := struct {
			orchestrator.WTPostCreateResult
			TmuxWindow *tmuxWindowResult `json:"tmux_window,omitempty"`
		}{
			WTPostCreateResult: res,
			TmuxWindow:         winRes,
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return nil
	}

	if res.Agent != nil {
		fmt.Println(res.Agent.Agent.ID)
	} else {
		fmt.Println(res.Workspace.ID)
	}
	return nil
}

func runHookWTPreRemove(ctx context.Context, cli *api.Client, args []string) error {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"force-retire": true,
		"json":         true,
	})
	fs := flag.NewFlagSet("hook wt-pre-remove", flag.ContinueOnError)
	forceRetire := fs.Bool("force-retire", false, "Retire all agents bound to the worktree via normal retire (--discard-unsnapshotted semantics for unsnapshotted remote work)")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return fmt.Errorf("usage: yoke hook wt-pre-remove <worktree-path> [--force-retire] [--json]")
	}

	wtPath := strings.TrimSpace(pos[0])
	if absWT, aerr := filepath.Abs(wtPath); aerr == nil {
		wtPath = absWT
	}

	res, err := cli.HookWTPreRemove(ctx, orchestrator.WTPreRemoveRequest{
		WorktreePath: wtPath,
		ForceRetire:  *forceRetire,
	})
	if err != nil {
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.WTPreRemove != nil {
			if *asJSON {
				b, _ := json.MarshalIndent(res, "", "  ")
				fmt.Println(string(b))
				return &exitError{code: 1, silent: true, err: err}
			}
			return errors.New(sanitizeForTerminal(apiErr.Message))
		}
		return err
	}

	return writeWTPreRemoveResult(os.Stdout, os.Stderr, res, *asJSON)
}

// writeWTPreRemoveResult renders an allowed pre-remove result: JSON on stdout, or one human
// line per retired agent (ID, name, work_lost) on stderr.
func writeWTPreRemoveResult(stdout, stderr io.Writer, res orchestrator.WTPreRemoveResult, asJSON bool) error {
	if asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return nil
	}
	for _, r := range res.Retired {
		id, name := sanitizeForTerminal(r.AgentID), sanitizeForTerminal(r.Name)
		if r.WorkLost {
			fmt.Fprintf(stderr, "Retired %s (name=%s work_lost=true; WARNING: unsnapshotted remote work discarded)\n", id, name)
		} else {
			fmt.Fprintf(stderr, "Retired %s (name=%s work_lost=false)\n", id, name)
		}
	}
	return nil
}
