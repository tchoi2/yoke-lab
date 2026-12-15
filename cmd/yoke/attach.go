package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/tui"
)

func cmdAttach(args []string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("yoke attach", flag.ContinueOnError)
	inline := fs.Bool("inline", false, "Use scrollback-preserving inline attach instead of full-screen TUI")
	keepAwake := fs.Bool("keep-awake", false, "Hold TTL heartbeat keep-awake lease while attached")
	sockFlag := fs.String("socket", "", "Connect directly to C5 API Unix socket path")
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{"inline": true, "keep-awake": true})
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return errors.New("usage: yoke attach <target> [--inline] [--keep-awake] [--socket <path>]")
	}

	ctx := context.Background()
	var cli *api.Client
	if strings.TrimSpace(*sockFlag) != "" {
		cli = api.NewClient(strings.TrimSpace(*sockFlag))
	} else if cfg.Server != "" {
		cli, err = newRemoteCLIClient(cfg.Server, cfg.AuthToken)
		if err != nil {
			return err
		}
	} else {
		cli, err = newClient(ctx, cfg)
		if err != nil {
			return err
		}
	}
	return runAttachTarget(ctx, cli, strings.TrimSpace(pos[0]), *inline, *keepAwake, os.Stdin, os.Stdout)
}

// runAttachTarget resolves target via the canonical server-side resolver:
//   - Managed agent (exact ID, exact name, unique ID prefix, or owning ses_ ID) -> live managed-agent attach
//   - Ambiguous target (409 Conflict) -> fail closed with candidate list (never silently fall back)
//   - Not found as managed agent (404) -> seamlessly fall back to legacy sessionmanager attach
func runAttachTarget(ctx context.Context, cli *api.Client, target string, inline, keepAwake bool, in io.Reader, out io.Writer) error {
	det, err := cli.GetAgent(ctx, target)
	if err == nil && det.Agent.ID != "" && (det.Agent.Origin == "" || det.Agent.Origin == store.AgentOriginManaged) {
		return tui.RunManagedAgentAttach(ctx, cli, tui.ManagedAgentAttachOptions{
			Target:    det.Agent.ID,
			Inline:    inline,
			KeepAwake: keepAwake,
			In:        in,
			Out:       out,
		})
	}
	if err != nil {
		var apiErr *api.APIError
		if errors.As(err, &apiErr) {
			if apiErr.StatusCode == http.StatusConflict {
				return err
			}
			if apiErr.StatusCode != http.StatusNotFound {
				return err
			}
		} else {
			return err
		}
	}
	return tui.RunAttachREPLWithOptions(ctx, cli, tui.SyncedTUIOptions{
		SessionID: target,
		Inline:    inline,
		In:        in,
		Out:       out,
	})
}

type remoteOpenOptions struct {
	WorkDir        string
	Driver         string
	SpecRef        string
	Name           string
	RepoRef        string
	EgressProfile  string
	IsolationLevel string
	Prompt         string
	Inline         bool
	KeepAwake      bool
	In             io.Reader
	Out            io.Writer
	ErrOut         io.Writer
}

func runRemoteOpenAndAttach(ctx context.Context, cli *api.Client, opts remoteOpenOptions) error {
	errOut := opts.ErrOut
	if errOut == nil {
		errOut = os.Stderr
	}
	resp, err := cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{
		Managed:        true,
		Remote:         true,
		Driver:         opts.Driver,
		SpecRef:        opts.SpecRef,
		WorkDir:        opts.WorkDir,
		RepoRef:        opts.RepoRef,
		EgressProfile:  opts.EgressProfile,
		IsolationLevel: opts.IsolationLevel,
		Prompt:         opts.Prompt,
		SenderID:       "tui",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			Name: opts.Name,
		},
	})
	if err != nil {
		return err
	}
	if resp.DirtyCheckoutNotice != "" {
		fmt.Fprintf(errOut, "Notice: %s\n", sanitizeForTerminal(resp.DirtyCheckoutNotice))
	}
	// Warm-on-open via daemon-owned API when no founding prompt was provided,
	// so the remote sandbox boots/hydrates in the background while the user types.
	if strings.TrimSpace(opts.Prompt) == "" {
		if _, perr := cli.PrewarmAgent(ctx, resp.Agent.ID); perr != nil {
			fmt.Fprintf(errOut, "Warning: prewarm request failed: %s\n", sanitizeForTerminal(perr.Error()))
		}
	}
	return tui.RunManagedAgentAttach(ctx, cli, tui.ManagedAgentAttachOptions{
		Target:    resp.Agent.ID,
		Inline:    opts.Inline,
		KeepAwake: opts.KeepAwake,
		In:        opts.In,
		Out:       opts.Out,
	})
}
