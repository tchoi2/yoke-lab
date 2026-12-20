package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/acp"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/adapter/claudecode"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/adapter/opencode"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/discovery"
	"github.com/tchoi2/yoke/internal/engine"
	"github.com/tchoi2/yoke/internal/install"
	"github.com/tchoi2/yoke/internal/jumpfeed"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/templates"
	"github.com/tchoi2/yoke/internal/tools"
	"github.com/tchoi2/yoke/internal/topology"
	"github.com/tchoi2/yoke/internal/tui"
	"github.com/tchoi2/yoke/internal/web"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/internal/wsd"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

var (
	version = "0.6.0"
	commit  = "dev"
)

type exitError struct {
	code   int
	silent bool
	err    error
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitError) Unwrap() error { return e.err }

func main() {
	bwrap.MaybeRunJailExec()
	wsd.MaybeRunWSD()
	if err := run(os.Args[1:]); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if !ee.silent && ee.err != nil {
				fmt.Fprintf(os.Stderr, "yoke: %v\n", ee.err)
			}
			os.Exit(ee.code)
		}
		fmt.Fprintf(os.Stderr, "yoke: %v\n", err)
		os.Exit(1)
	}
}

// extractGlobalFlags strips --server from args (anywhere) and returns it.
func extractGlobalFlags(args []string) (string, []string) {
	var server string
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--server" && i+1 < len(args):
			server = args[i+1]
			i++
		case strings.HasPrefix(a, "--server="):
			server = strings.TrimPrefix(a, "--server=")
		default:
			rest = append(rest, a)
		}
	}
	return server, rest
}

func newRemoteCLIClient(serverURL, authToken string) (*api.Client, error) {
	srv := strings.TrimSpace(serverURL)
	tok := strings.TrimSpace(authToken)
	if tok == "" {
		return nil, fmt.Errorf("TCP server %q requires an auth token: set YOKE_AUTH_TOKEN, YOKE_AUTH_TOKEN_FILE, or auth_token in ~/.config/yoke/config.toml (or omit --server to use the local Unix socket)", srv)
	}
	return api.NewRemoteClient(srv, tok), nil
}

func newClient(ctx context.Context, cfg config.Config) (*api.Client, error) {
	if cfg.Server != "" {
		return newRemoteCLIClient(cfg.Server, cfg.AuthToken)
	}
	if _, err := install.EnsureDaemonRunning(ctx, cfg); err != nil {
		return nil, err
	}
	return api.NewClient(cfg.SocketPath), nil
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "__fake-sandbox-driver" {
		return fakedriver.RunCLI(args[1:], os.Stdin, os.Stdout, os.Stderr)
	}
	server, args := extractGlobalFlags(args)
	if len(args) > 0 && server != "" {
		switch args[0] {
		case "serve", "service-run", "acp", "install", "uninstall", "setup", "keys", "auth", "conformance", "wsd", "__wsd":
			return fmt.Errorf("--server is not supported for %s", args[0])
		}
	}
	if server != "" {
		_ = os.Setenv("YOKE_SERVER", server)
	}
	if len(args) > 0 {
		switch args[0] {
		case "serve", "service-run":
			return cmdServe(args[1:])
		case "wsd", "__wsd":
			if rc := wsd.RunCLI(args[1:]); rc != 0 {
				return fmt.Errorf("wsd exited with status %d", rc)
			}
			return nil
		case "sessions", "session":
			return cmdSessions(args[1:])
		case "agents", "agent":
			return cmdAgents(args[1:])
		case "attach":
			return cmdAttach(args[1:])
		case "status":
			return cmdStatus(args[1:])
		case "doctor":
			return cmdDoctor(args[1:])
		case "sandboxes", "sandbox":
			return cmdSandboxes(args[1:])
		case "approvals", "approval":
			return cmdApprovals(args[1:])
		case "specs", "spec":
			return cmdSpecs(args[1:])
		case "view", "views":
			return cmdView(args[1:])
		case "hook", "hooks":
			return cmdHook(args[1:])
		case "conformance":
			return cmdConformance(args[1:])
		case "bots", "bot", "templates":
			return cmdBots(args[0], args[1:])
		case "create":
			return cmdSessions(append([]string{"create"}, args[1:]...))
		case "acp":
			return cmdACP(args[1:])
		case "install":
			return cmdInstall(args[1:])
		case "uninstall":
			return cmdUninstall(args[1:])
		case "version", "--version", "-v", "-V":
			fmt.Printf("yoke v%s (%s) %s/%s\n", strings.TrimPrefix(version, "v"), commit, runtime.GOOS, runtime.GOARCH)
			return nil
		case "web", "ui":
			return cmdWeb(args[1:])
		case "models":
			return cmdModels()
		case "providers":
			return cmdProviders()
		case "setup", "keys", "auth":
			return cmdSetup(args[1:])
		}
	}
	return cmdDirectOrREPL(args)
}

func cmdSetup(args []string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()
	if _, err := install.EnsureDaemonRunning(ctx, cfg); err != nil {
		return err
	}
	cli := api.NewClient(cfg.SocketPath)

	// Support non-interactive `yoke setup gemini <KEY>` / `yoke keys set gemini <KEY>` as well as interactive wizard!
	if len(args) > 0 && args[0] == "set" {
		args = args[1:]
	}
	if len(args) == 2 {
		req := api.SaveProviderKeysRequest{}
		switch strings.ToLower(args[0]) {
		case "gemini", "google":
			req.GeminiAPIKey = args[1]
		case "anthropic", "claude":
			req.AnthropicAPIKey = args[1]
		case "openai":
			req.OpenAIAPIKey = args[1]
		case "local":
			req.LocalAPIKey = args[1]
		default:
			return fmt.Errorf("unknown provider %q (expected gemini, anthropic, openai, or local)", args[0])
		}
		resp, err := cli.SaveProviderKeys(ctx, req)
		if err != nil {
			return err
		}
		fmt.Printf("✓ Verified & saved (%s) to %s (0600)\n", strings.Join(resp.Verified, ", "), config.DefaultEnvPath())
		return nil
	}
	return tui.RunSetupWizard(ctx, cli, os.Stdin, os.Stdout)
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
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
	if *asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	writeStatusText(os.Stdout, st)
	return nil
}

func cmdModels() error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	rtr := provider.NewRouter(cfg)
	models := rtr.CatalogModels()
	fmt.Printf("%-30s %-10s %-8s %-7s %-24s %s\n", "MODEL ID", "PROVIDER", "CONTEXT", "READY", "EFFORTS", "LABEL")
	for _, m := range models {
		ready := "no"
		if m.Available {
			ready = "yes"
		}
		fmt.Printf("%-30s %-10s %-8s %-7s %-24s %s\n",
			m.ID, m.Provider, fmt.Sprintf("%dk", (m.ContextWindow+500)/1000), ready, strings.Join(m.Efforts, ","), m.Label)
	}
	return nil
}

func cmdProviders() error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	rtr := provider.NewRouter(cfg)
	fmt.Printf("%-14s %-10s %-7s %-42s %s\n", "PROVIDER", "KIND", "READY", "BASE URL", "DETAIL")
	for _, p := range rtr.ProviderStatuses() {
		ready := "no"
		if p.Configured {
			ready = "yes"
		}
		fmt.Printf("%-14s %-10s %-7s %-42s %s\n", p.Name, p.Kind, ready, p.BaseURL, p.Detail)
	}
	return nil
}

func cmdBots(verb string, args []string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()
	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}

	if verb == "templates" || len(args) == 0 || args[0] == "templates" || args[0] == "list" || args[0] == "ls" {
		tmpls, err := cli.ListTemplates(ctx)
		if err != nil {
			tmpls = templates.ListTemplates()
		}
		fmt.Printf("Templates directory: %s  |  Bots directory: %s\n\n", templates.UserTemplatesDir(), templates.UserBotsDir())
		fmt.Printf("%-18s %-18s %-8s %-12s %s\n", "TEMPLATE ID", "NAME", "COMPACT", "MODE", "DESCRIPTION")
		for _, t := range tmpls {
			fmt.Printf("%-18s %-18s %-8s %-12s %s\n",
				t.ID, t.Manifest.Name, fmt.Sprintf("%dk", t.Manifest.CompactTokens/1000), t.Manifest.CompactionMode, t.Manifest.Description)
		}
		return nil
	}

	if args[0] == "create" || args[0] == "new" || args[0] == "add" {
		fs := flag.NewFlagSet("bots create", flag.ContinueOnError)
		id := fs.String("id", "", "Bot slug")
		title := fs.String("title", "", "Bot display title")
		dir := fs.String("dir", "", "Directory to store bot files (default ~/yoke/bots/<slug>)")
		cwd := fs.String("cwd", "", "Alias for --dir")
		tmpl := fs.String("template", "chief-of-staff", "Template name under ~/yoke/templates/<name>")
		model := fs.String("model", "", "Model override")
		effort := fs.String("effort", "", "Effort override")
		prompt := fs.String("prompt", "", "Override first_message from .yoke/session.json")
		noFirst := fs.Bool("no-first-message", false, "Skip sending first_message automatically")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		botDir := strings.TrimSpace(*dir)
		if botDir == "" {
			botDir = strings.TrimSpace(*cwd)
		}
		meta, err := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
			ID:               *id,
			Title:            *title,
			Cwd:              botDir,
			Kind:             store.KindBot,
			Template:         *tmpl,
			Model:            *model,
			Effort:           *effort,
			InitialPrompt:    *prompt,
			SendFirstMessage: !*noFirst,
		})
		if err != nil {
			return err
		}
		fmt.Printf("✓ Created pinned bot %q (template=%s, repo=%s)\n", meta.ID, meta.Template, meta.Cwd)
		return nil
	}
	return fmt.Errorf("unknown bots subcommand %q (try: `yoke bots templates` or `yoke bots create --id ops-cos --template chief-of-staff`)", args[0])
}

func cmdWeb(args []string) error {
	if len(args) > 0 && args[0] == "logout" {
		return cmdWebLogout(args[1:])
	}
	if len(args) > 0 && args[0] == "login" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("web", flag.ContinueOnError)
	openBrowser := fs.Bool("open", false, "Open the one-time login URL in your default browser")
	noOpen := fs.Bool("no-open", false, "Print the one-time login URL without opening a browser")
	asJSON := fs.Bool("json", false, "Output login URL and nonce metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unknown web subcommand %q (try: yoke web login [--open|--no-open] [--json] or yoke web logout --all [--json])", fs.Arg(0))
	}
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()
	var webURLs []string
	var mode string
	if cfg.Server != "" {
		mode = "remote"
		webURLs = []string{strings.TrimRight(cfg.Server, "/")}
	} else {
		// Connect to existing daemon socket if present; otherwise auto-start daemon.
		if _, serr := os.Stat(cfg.SocketPath); serr == nil {
			mode = "running"
		} else {
			boot, berr := install.EnsureDaemonRunning(ctx, cfg)
			if berr != nil {
				return berr
			}
			mode = boot.Mode
			webURLs = boot.WebURLs
		}
	}
	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}
	nonceResp, err := cli.MintWebLoginNonce(ctx)
	if err != nil {
		return err
	}
	if len(webURLs) == 0 {
		if st, serr := cli.Status(ctx); serr == nil && len(st.WebURLs) > 0 {
			webURLs = st.WebURLs
		}
	}
	baseURL := ""
	for _, u := range webURLs {
		if strings.Contains(u, "127.0.0.1") || strings.Contains(u, "localhost") {
			baseURL = strings.TrimRight(u, "/")
			break
		}
	}
	if baseURL == "" && len(webURLs) > 0 {
		baseURL = strings.TrimRight(webURLs[0], "/")
	}
	if baseURL == "" {
		addr := strings.TrimSpace(cfg.ListenAddr)
		if addr == "" {
			addr = "127.0.0.1:7070"
		}
		if strings.HasPrefix(addr, "0.0.0.0:") {
			addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
		} else if strings.HasPrefix(addr, ":") {
			addr = "127.0.0.1" + addr
		}
		baseURL = "http://" + addr
	}
	loginPath := nonceResp.LoginPath
	if loginPath == "" {
		loginPath = "/ui/login?nonce=" + nonceResp.Nonce
	}
	loginURL := baseURL + loginPath
	if *openBrowser && !*noOpen {
		var openCmd *exec.Cmd
		switch runtime.GOOS {
		case "darwin":
			openCmd = exec.Command("open", loginURL)
		default:
			openCmd = exec.Command("xdg-open", loginURL)
		}
		_ = openCmd.Start()
	}
	if *asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"mode":       mode,
			"url":        loginURL,
			"login_path": loginPath,
			"nonce":      nonceResp.Nonce,
			"expires_at": nonceResp.ExpiresAt,
			"ttl_sec":    nonceResp.TTLSec,
			"web_urls":   webURLs,
		}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("YOKE Web UI (%s) - single-use login URL (expires in %ds):\n", mode, nonceResp.TTLSec)
	fmt.Printf("  %s\n", loginURL)
	return nil
}

func cmdWebLogout(args []string) error {
	fs := flag.NewFlagSet("web logout", flag.ContinueOnError)
	all := fs.Bool("all", false, "Revoke all active Web UI browser sessions")
	asJSON := fs.Bool("json", false, "Output revocation result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q (usage: yoke web logout --all [--json])", fs.Arg(0))
	}
	if !*all {
		return fmt.Errorf("usage: yoke web logout --all [--json] (specify --all to revoke all active Web UI sessions)")
	}
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Server) != "" {
		return fmt.Errorf("yoke web logout --all is only permitted over the local Unix socket (unset --server / YOKE_SERVER)")
	}
	if _, serr := os.Stat(cfg.SocketPath); serr != nil {
		return fmt.Errorf("daemon Unix socket not found at %s: %w", cfg.SocketPath, serr)
	}
	ctx := context.Background()
	cli := api.NewClient(cfg.SocketPath)
	res, err := cli.RevokeAllWebSessions(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("Revoked %d Web UI session(s).\n", res.Revoked)
	return nil
}

func cmdDirectOrREPL(args []string) error {
	fs := flag.NewFlagSet("yoke", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to config.toml")
	_ = fs.String("server", "", "Remote yoke server base URL (or set YOKE_SERVER)")
	sessID := fs.String("session", "", "Session ID (attaches or creates session synced with Web UI)")
	promptStr := fs.String("prompt", "", "Run one-shot non-interactive turn and exit")
	shortPrompt := fs.String("p", "", "Alias for -prompt")
	remoteFlag := fs.Bool("remote", false, "Spawn a managed remote sandbox agent and open live streaming attach")
	driverFlag := fs.String("driver", "", "Remote sandbox driver name (implies --remote)")
	specFlag := fs.String("spec", "", "Agent spec ref for --remote (defaults to sandbox.default_spec)")
	nameFlag := fs.String("name", "", "Optional agent name for --remote")
	repoRefFlag := fs.String("repo-ref", "", "Git ref to pin for --remote (default: HEAD commit OID)")
	egressFlag := fs.String("egress", "", "Egress profile override for --remote")
	isolationFlag := fs.String("isolation", "", "Isolation level override for --remote")
	inlineFlag := fs.Bool("inline", false, "Use scrollback-preserving inline attach instead of full-screen TUI")
	keepAwakeFlag := fs.Bool("keep-awake", false, "Hold a TTL heartbeat keep-awake lease while attached")
	outSchemaPath := fs.String("output-schema", "", "JSON schema file for structured batch output")
	steerFlag := fs.Bool("steer", false, "Inject prompt as mid-turn steer on session")
	parkFlag := fs.Bool("message", false, "Park message in session inbox without starting a run")
	standaloneFlag := fs.Bool("standalone", false, "Run isolated in-process session without starting systemd daemon")
	modelFlag := fs.String("model", "", "Override model (e.g. openai/gpt-6.2-astra, gemini-4-neon, anthropic/claude-opus-4-6)")
	effortFlag := fs.String("effort", "", "Override reasoning effort (minimal|low|medium|high|xhigh)")
	cwdFlag := fs.String("cwd", "", "Working directory (default: current directory)")
	reloadFlag := fs.Bool("reload-prompt", true, "Reload MEMORY.md changes before each run")
	memFileFlag := fs.String("memory-file", "MEMORY.md", "External memory file path")
	compactPct := fs.Int("compact-percent", 0, "Auto-compaction context window percentage")
	compactTok := fs.Int("compact-tokens", 0, "Auto-compaction token ceiling")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *modelFlag != "" {
		cfg.Model = provider.ResolveModelID(*modelFlag)
		if *effortFlag == "" {
			cfg.Effort = provider.NormalizeEffort(cfg.Model, "")
		}
	}
	if *effortFlag != "" {
		cfg.Effort = provider.NormalizeEffort(cfg.Model, *effortFlag)
	}
	cfg.ReloadPrompt = *reloadFlag
	cfg.MemoryFile = *memFileFlag
	if *compactPct > 0 {
		cfg.CompactPercent = *compactPct
	}
	if *compactTok > 0 {
		cfg.CompactTokens = *compactTok
	}
	cfg.Normalize()

	cwd := *cwdFlag
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	cwd, _ = filepath.Abs(cwd)

	effectivePrompt := strings.TrimSpace(*promptStr)
	if effectivePrompt == "" {
		effectivePrompt = strings.TrimSpace(*shortPrompt)
	}
	*promptStr = effectivePrompt

	// Remote Managed Agent Mode (`yoke --remote` or `yoke --driver <name>`):
	// Spawns a managed remote agent using daemon-enforced defaults, fires warm-on-open
	// prewarm via daemon API when no founding prompt is given, and opens live attach TUI immediately.
	if *remoteFlag || strings.TrimSpace(*driverFlag) != "" {
		ctx := context.Background()
		cli, cerr := newClient(ctx, cfg)
		if cerr != nil {
			return cerr
		}
		return runRemoteOpenAndAttach(ctx, cli, remoteOpenOptions{
			WorkDir:        cwd,
			Driver:         strings.TrimSpace(*driverFlag),
			SpecRef:        strings.TrimSpace(*specFlag),
			Name:           strings.TrimSpace(*nameFlag),
			RepoRef:        strings.TrimSpace(*repoRefFlag),
			EgressProfile:  strings.TrimSpace(*egressFlag),
			IsolationLevel: strings.TrimSpace(*isolationFlag),
			Prompt:         effectivePrompt,
			Inline:         *inlineFlag,
			KeepAwake:      *keepAwakeFlag,
			In:             os.Stdin,
			Out:            os.Stdout,
			ErrOut:         os.Stderr,
		})
	}

	// Default Interactive Mode (`yoke` or `yoke -session <id>`):
	// 1. Auto-starts systemd `yoke.service` (or background daemon) + Web UI + schedules
	// 2. Opens the live Daemon-Synced TUI sharing 100% of sessions with the Web UI!
	if !*standaloneFlag && *promptStr == "" {
		ctx := context.Background()
		if cfg.Server != "" {
			cli, cerr := newClient(ctx, cfg)
			if cerr != nil {
				return cerr
			}
			return tui.RunSyncedTUI(ctx, cli, tui.SyncedTUIOptions{
				SessionID: *sessID,
				Cwd:       cwd,
				Model:     cfg.Model,
				ModeLabel: "remote",
				WebURLs:   []string{cfg.Server},
			})
		}
		boot, berr := install.EnsureDaemonRunning(ctx, cfg)
		if berr != nil {
			return berr
		}
		cli := api.NewClient(cfg.SocketPath)
		return tui.RunSyncedTUI(ctx, cli, tui.SyncedTUIOptions{
			SessionID: *sessID,
			Cwd:       cwd,
			Model:     cfg.Model,
			ModeLabel: boot.Mode,
			SockPath:  cfg.SocketPath,
			WebURLs:   boot.WebURLs,
		})
	}

	// Shell-driven durable session against the live daemon (`yoke -session <id> -prompt "..." [--steer|--message]`)
	if !*standaloneFlag && *sessID != "" && *outSchemaPath == "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		cli, berr := newClient(ctx, cfg)
		if berr != nil {
			return berr
		}
		if _, ierr := cli.InspectSession(ctx, *sessID, 1); ierr != nil {
			if _, cerr := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
				ID:     *sessID,
				Title:  filepath.Base(cwd),
				Cwd:    cwd,
				Model:  cfg.Model,
				Effort: cfg.Effort,
			}); cerr != nil {
				return cerr
			}
		}
		if *steerFlag || *parkFlag {
			mode := store.DeliverySteer
			if *parkFlag {
				mode = store.DeliveryPark
			}
			if serr := cli.Submit(ctx, *sessID, mode, "cli", *promptStr); serr != nil {
				return serr
			}
			fmt.Printf("Submitted (%s) to session %s\n", mode, *sessID)
			return nil
		}

		doneCh := make(chan error, 1)
		readyCh := make(chan struct{})
		sCtx, sCancel := context.WithCancel(ctx)
		defer sCancel()
		go func() {
			_ = cli.StreamEventsReady(sCtx, *sessID, func() {
				select {
				case <-readyCh:
				default:
					close(readyCh)
				}
			}, func(ev engine.Event) {
				switch ev.Type {
				case engine.EventTextDelta:
					fmt.Print(sanitizeForTerminal(ev.Text))
				case engine.EventRunEnd:
					select {
					case doneCh <- nil:
					default:
					}
				case engine.EventError:
					select {
					case doneCh <- errors.New(ev.Text):
					default:
					}
				}
			})
		}()
		select {
		case <-readyCh:
		case <-time.After(500 * time.Millisecond):
		}
		if serr := cli.Submit(ctx, *sessID, store.DeliveryFollowUp, "cli", *promptStr); serr != nil {
			return serr
		}
		select {
		case rerr := <-doneCh:
			fmt.Println()
			return rerr
		case <-ctx.Done():
			_ = cli.Cancel(context.Background(), *sessID)
			return ctx.Err()
		}
	}

	id := *sessID
	if id == "" {
		id = "cli_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	}

	// Open session.db and acquire singleton lease in-process
	st, err := store.OpenSessionStore(cfg.SessionDBPath(id))
	if err != nil {
		return err
	}
	defer st.Close()

	holderID := "cli_" + uuid.NewString()
	if err := st.AcquireLease(holderID, "cli", 30*time.Second); err != nil {
		if errors.Is(err, store.ErrLeaseHeld) {
			return fmt.Errorf("%w — session %q is active in `yoke serve`; use `yoke sessions attach %s` or `yoke sessions send %s ...`", err, id, id, id)
		}
		return err
	}
	defer func() { _ = st.ReleaseLease(holderID) }()
	_, _ = st.RecoverInterruptedRuns()

	scfg := store.DefaultSessionConfig(cfg.Model)
	scfg.Effort = cfg.Effort
	scfg.ReloadPrompt = cfg.ReloadPrompt
	scfg.MemoryFile = cfg.MemoryFile
	scfg.CompactPercent = cfg.CompactPercent
	scfg.CompactTokens = cfg.CompactTokens
	meta, err := st.InitOrLoadMeta(store.SessionMeta{
		ID:    id,
		Title: filepath.Base(cwd),
		Kind:  store.KindStandard,
		Cwd:   cwd,
	}, scfg)
	if err != nil {
		return err
	}

	if *parkFlag && *promptStr != "" {
		_, err := st.EnqueueSubmission(store.DeliveryPark, "cli", *promptStr, nil)
		return err
	}

	prov := provider.NewRouter(cfg)
	if *modelFlag == "" {
		scfg.Model = prov.PreferredModel(cfg.Model)
		_ = st.SaveSessionConfig(scfg)
	}
	eng := engine.New(meta.ID, meta.Cwd, meta.Kind, cfg, st, prov, nil)

	// One-shot batch / shell-driven durable session mode
	if *promptStr != "" {
		var schemaBytes json.RawMessage
		if *outSchemaPath != "" {
			b, rerr := os.ReadFile(*outSchemaPath)
			if rerr != nil {
				return rerr
			}
			schemaBytes = json.RawMessage(b)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		streamed := false
		if len(schemaBytes) == 0 {
			eng.OnEvent = func(ev engine.Event) {
				if ev.Type == engine.EventTextDelta {
					streamed = true
					fmt.Print(sanitizeForTerminal(ev.Text))
				}
			}
		}
		out, rerr := eng.RunRootTurn(ctx, engine.TurnParams{
			TriggerSource: "batch",
			DirectPrompt:  *promptStr,
			OutputSchema:  schemaBytes,
		})
		if rerr != nil {
			return rerr
		}
		if len(schemaBytes) > 0 {
			fmt.Println(out.FinalText)
		} else if !streamed {
			fmt.Println(sanitizeForTerminal(out.FinalText))
		} else {
			fmt.Println()
		}
		return nil
	}

	// Interactive Inline TUI REPL
	return tui.RunLocalREPL(context.Background(), eng, st, meta)
}

func newProductionWorkspaceStore(cfg config.Config, dstore store.Store) *workspace.GitWorktreeStore {
	ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         cfg.WorktreesDir(),
		PrivateStoreDir: filepath.Join(cfg.DataDir, "workspace-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(dstore),
	})
	ws.SetPersistSnapshots(true)
	return ws
}

func newProductionBundleStore(cfg config.Config, dstore store.Store) *workspace.GitBundleStore {
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(cfg.DataDir, "remote-worktrees"),
		PrivateStoreDir: filepath.Join(cfg.DataDir, "remote-workspace-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(dstore),
	})
	bs.SetPersistSnapshots(true)
	return bs
}

func parseOptionalDuration(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	return time.ParseDuration(raw)
}

// wakeQueueConfig maps the validated [orchestrator] settings onto the wake queue.
func wakeQueueConfig(oc config.OrchestratorConfig) orchestrator.WakeQueueConfig {
	return orchestrator.WakeQueueConfig{
		MaxActive:       oc.EffectiveMaxActive(),
		ColdBootsPerSec: oc.EffectiveColdBootsPerSec(),
		Burst:           oc.EffectiveColdBootBurst(),
	}
}

func newProductionRemoteDrivers(cfg config.Config) ([]orchestrator.RemoteDriverConfig, []*remote.Provider, error) {
	if err := cfg.Sandbox.Validate(); err != nil {
		return nil, nil, fmt.Errorf("invalid sandbox config: %w", err)
	}
	if len(cfg.Sandbox.Drivers) == 0 {
		return nil, nil, nil
	}
	driverCfgs := make([]orchestrator.RemoteDriverConfig, 0, len(cfg.Sandbox.Drivers))
	provs := make([]*remote.Provider, 0, len(cfg.Sandbox.Drivers))
	closeAll := func() {
		for _, p := range provs {
			_ = p.Close()
		}
	}
	for _, d := range cfg.Sandbox.Drivers {
		if err := config.ValidateDriverBinary(d.Bin); err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("sandbox.drivers[%q]: %w", d.Name, err)
		}
		kaInt, err := parseOptionalDuration(d.KeepaliveInterval)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("sandbox.drivers[%q]: keepalive_interval: %w", d.Name, err)
		}
		kaTimeout, err := parseOptionalDuration(d.KeepaliveTimeout)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("sandbox.drivers[%q]: keepalive_timeout: %w", d.Name, err)
		}
		pollInt, err := parseOptionalDuration(d.PollInterval)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("sandbox.drivers[%q]: poll_interval: %w", d.Name, err)
		}
		statusTimeout, err := parseOptionalDuration(d.StatusTimeout)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("sandbox.drivers[%q]: status_timeout: %w", d.Name, err)
		}

		driverEnv := config.ResolveDriverEnv(d, nil)
		prov, err := remote.NewProvider(remote.Config{
			Name:                            d.Name,
			DriverBin:                       d.Bin,
			DriverArgs:                      append([]string(nil), d.Args...),
			DriverDir:                       d.Dir,
			DriverEnv:                       driverEnv,
			MinIsolation:                    d.EffectiveMinIsolation(),
			RequireAttestationSource:        strings.TrimSpace(d.RequireAttestationSource),
			AllowDelegatedEgressCredentials: d.AllowDelegatedEgressCredentials,
			KeepaliveInterval:               kaInt,
			KeepaliveTimeout:                kaTimeout,
			MaxMissedKeepalives:             d.MaxMissedKeepalives,
			PollInterval:                    pollInt,
			StatusTimeout:                   statusTimeout,
			RejectSecretEnv:                 d.RejectSecretEnv,
		})
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("sandbox.drivers[%q]: %w", d.Name, err)
		}
		provs = append(provs, prov)
		driverCfgs = append(driverCfgs, orchestrator.RemoteDriverConfig{
			Name:                       strings.TrimSpace(d.Name),
			Provider:                   prov,
			MinIsolation:               d.EffectiveMinIsolation(),
			DefaultEgressProfile:       strings.TrimSpace(d.EgressProfile),
			AllowUnenforcedDeniedPaths: d.AllowUnenforcedDeniedPaths,
			AllowLoopbackReplay:        d.AllowLoopbackReplay,
			RemoteClaudeBinary:         strings.TrimSpace(d.RemoteClaudeBinary),
			DefaultClaudeVersion:       strings.TrimSpace(d.DefaultClaudeVersion),
			RemoteOpencodeBinary:       strings.TrimSpace(d.RemoteOpencodeBinary),
			DefaultOpencodeVersion:     strings.TrimSpace(d.DefaultOpencodeVersion),
			RemoteAgyBinary:            strings.TrimSpace(d.RemoteAgyBinary),
			DefaultAgyVersion:          strings.TrimSpace(d.DefaultAgyVersion),
			AgyInstallURL:              strings.TrimSpace(d.AgyInstallURL),
			AgyInstallSHA512:           strings.ToLower(strings.TrimSpace(d.AgyInstallSHA512)),
			AgyGatewayURL:              strings.TrimSpace(d.AgyGatewayURL),
			AgyGatewayWireProtocol:     strings.ToLower(strings.TrimSpace(d.AgyGatewayWireProtocol)),
			AgyGatewayModels:           append([]string(nil), d.AgyGatewayModels...),
			SleepTiers:                 append([]string(nil), d.SleepTiers...),
		})
	}
	return driverCfgs, provs, nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("yoke serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to config.toml")
	listen := fs.String("listen", "", "HTTP Web UI listen address (e.g. 0.0.0.0:7070)")
	sock := fs.String("socket", "", "Unix socket path for api.sock")
	ingestSock := fs.String("ingest-socket", "", "Unix socket path for C9 ingest.sock")
	archiveAfter := fs.String("archive-after", "", "Auto-archive settled unpinned idle sessions after duration (default 720h = 30d; 0 disables)")
	noWeb := fs.Bool("no-web", false, "Disable TCP Web UI listener and serve Web UI + API exclusively over the Unix domain socket")
	trustedGatewayUID := fs.Int("trusted-gateway-uid", -1, "Linux UID of yoke-gateway trusted over SO_PEERCRED on api.sock (-1 disables)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *trustedGatewayUID >= 0 {
		cfg.AILab.TrustedGatewayUID = *trustedGatewayUID
	}
	if *listen != "" {
		cfg.ListenAddr = *listen
	}
	if *sock != "" {
		cfg.SocketPath = *sock
	}
	if *ingestSock != "" {
		cfg.IngestSocketPath = *ingestSock
	}
	if *archiveAfter != "" {
		cfg.ArchiveAfter = *archiveAfter
	}
	cfg.Normalize()
	if err := cfg.Orchestrator.Validate(); err != nil {
		return fmt.Errorf("invalid orchestrator config: %w", err)
	}
	requireMode, err := cfg.Sandbox.SandboxRequireMode()
	if err != nil {
		return fmt.Errorf("invalid sandbox config: %w", err)
	}

	dataLock, err := api.AcquireDataDirLock(cfg.DataDir)
	if err != nil {
		return err
	}
	defer dataLock.Close()

	remoteDriverCfgs, remoteProvs, err := newProductionRemoteDrivers(cfg)
	if err != nil {
		return err
	}
	defer func() {
		for _, p := range remoteProvs {
			_ = p.Close()
		}
	}()
	sleepResumeTimeout, err := cfg.Sandbox.Sleep.ResumeTimeoutDuration()
	if err != nil {
		return err
	}
	sleepColdAfter, err := cfg.Sandbox.Sleep.ColdAfterDuration()
	if err != nil {
		return err
	}
	sleepHotMaxBytes, err := cfg.Sandbox.Sleep.HotMaxBytes()
	if err != nil {
		return err
	}
	sleepAdvertMaxAge, err := cfg.Sandbox.Sleep.AdvertMaxAgeDuration()
	if err != nil {
		return err
	}
	sleepDemoteTimeout, err := cfg.Sandbox.Sleep.DemoteTimeoutDuration()
	if err != nil {
		return err
	}
	remoteIdleTimeout, err := cfg.Sandbox.IdleTimeoutDuration()
	if err != nil {
		return err
	}
	disableRemoteIdle := remoteIdleTimeout == 0
	orphanScanInterval, err := cfg.Sandbox.OrphanScanIntervalDuration()
	if err != nil {
		return err
	}
	disableOrphanScan := orphanScanInterval == 0
	orphanGracePeriod, err := cfg.Sandbox.OrphanGracePeriodDuration()
	if err != nil {
		return err
	}

	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		return err
	}
	defer dstore.Close()
	if dataLock.Enforced() {
		// Exclusive flock proves any prior daemon process for this DataDir has exited;
		// expire its stale leader lease (preserving monotonic fence_token) so startup
		// crash recovery runs immediately instead of waiting out the old TTL.
		_ = dstore.ExpireStaleLeaderLease()
	}

	prov := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, dstore, prov)
	if err != nil {
		return err
	}
	defer mgr.Close()

	serveCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The Guard owns the local I2 jail lifecycle. A transient prerequisite probe
	// failure (timeout under host load) never downgrades to I1: the jail stays the
	// active provider, unverified and fail-closed, while a background loop re-probes.
	// Only a deterministic "unsupported" result under require=auto (or an explicit
	// require=none) yields advisory I1.
	var bwrapInner sandbox.Provider
	if requireMode != config.SandboxRequireNone {
		bwrapInner = bwrap.NewProvider(bwrap.WithForbiddenSockets(cfg.SocketPath))
	}
	isoGuard, err := bwrap.NewGuard(bwrap.GuardConfig{Require: requireMode, Inner: bwrapInner})
	if err != nil {
		return err
	}
	isoGuard.Start(serveCtx)
	defer isoGuard.Close()
	mgr.SetIsolationStatusFunc(isoGuard.IsolationStatus)
	var (
		activeSandbox = isoGuard.Sandbox()
		runtimeIso    = isoGuard.IsolationStatus().Level
	)

	natAdp, err := native.New(native.Config{
		Store:       dstore,
		Provider:    prov,
		BaseConfig:  cfg,
		SessionsDir: cfg.SessionsDir(),
		Sandbox:     activeSandbox,
	})
	if err != nil {
		return err
	}
	defer natAdp.Close()

	// Tell every harness launcher which env names and values are daemon secrets so
	// configured [[providers]].api_key_env variables are never inherited and jailed
	// launches can verify no secret value reaches the jail. Re-read from disk (cached
	// briefly: this runs on every tool launch) so Settings updates apply.
	agentproc.SetDaemonSecretSource(newDaemonSecretSource(cfg))
	defer agentproc.SetDaemonSecretSource(nil)

	ccAdp, err := claudecode.New(claudecode.Config{
		Binary:  strings.TrimSpace(os.Getenv("YOKE_CLAUDE_BIN")),
		Store:   dstore,
		Sandbox: activeSandbox,
		// Zone 1 model key for the local jail's broker gateway; the jail itself only
		// ever sees the placeholder. Re-read per launch so Settings updates apply.
		GatewayCredential: func(upstream string) string {
			c := cfg
			if fresh, lerr := config.Load(""); lerr == nil {
				c = fresh
			}
			k, _ := c.GatewayCredentialForUpstream(upstream)
			return k
		},
	})
	if err != nil {
		return err
	}
	ocAdp, err := opencode.New(opencode.Config{
		Store:   dstore,
		Sandbox: activeSandbox,
	})
	if err != nil {
		return err
	}
	defer ocAdp.Close()

	placeholderLedger, err := workspace.OpenPlaceholderLedger(filepath.Join(cfg.DataDir, "agy-mask-placeholders.json"))
	if err != nil {
		return fmt.Errorf("open mask placeholder ledger: %w", err)
	}
	if removed, preserved, cerr := placeholderLedger.CleanupStale(); cerr != nil {
		return fmt.Errorf("cleanup stale mask placeholders on startup: %w", cerr)
	} else {
		if len(removed) > 0 {
			fmt.Fprintf(os.Stderr, "yoke serve: cleaned %d stale workspace mask placeholder(s) on startup\n", len(removed))
		}
		if len(preserved) > 0 {
			fmt.Fprintf(os.Stderr, "yoke serve: warning: preserved %d modified workspace mask path(s) for fail-closed scan: %v\n", len(preserved), preserved)
		}
	}

	agyAdp, err := agy.New(agy.Config{
		Binary:            strings.TrimSpace(os.Getenv("YOKE_AGY_BIN")),
		Store:             dstore,
		Sandbox:           activeSandbox,
		HomeRootDir:       filepath.Join(cfg.DataDir, "agy-homes"),
		PlaceholderLedger: placeholderLedger,
		UseHostOAuth:      cfg.AgyUseHostOAuth,
		// Zone 1 model key for the local jail's broker gateway, from the
		// [[providers]] entry matching the upstream and the wire protocol's kind;
		// the jail itself only ever sees the placeholder. Re-read per launch so
		// Settings updates apply. Top-level keys are never used here.
		GatewayCredential: func(upstream, kind string) (string, string, bool) {
			c := cfg
			if fresh, lerr := config.Load(""); lerr == nil {
				c = fresh
			}
			return c.ProviderCredentialForUpstream(upstream, kind)
		},
	})
	if err != nil {
		return err
	}
	defer agyAdp.Close()

	if gitWarn, gerr := workspace.ValidateHostGitForPersistedWorkspaces(
		serveCtx,
		filepath.Join(cfg.DataDir, "workspace-objects"),
		filepath.Join(cfg.DataDir, "remote-workspace-objects"),
	); gerr != nil {
		return fmt.Errorf("host git compatibility check failed: %w", gerr)
	} else if gitWarn != "" {
		fmt.Fprintf(os.Stderr, "yoke: warning: %s\n", gitWarn)
	}

	wsStore := newProductionWorkspaceStore(cfg, dstore)
	wsStore.SetPlaceholderLedger(placeholderLedger)
	defer func() { _ = wsStore.Close(context.Background()) }()

	bundleStore := newProductionBundleStore(cfg, dstore)
	defer func() { _ = bundleStore.Close(context.Background()) }()

	ingestTokens := c9ingest.NewTokenRegistry()
	mgr.SetSessionTokenRevoker(ingestTokens.RevokeSession)

	defaultWorkDir, _ := os.Getwd()
	drv := orchestrator.NewLocalPlacementDriver(dstore, defaultWorkDir, natAdp, ccAdp, ocAdp, agyAdp)
	if activeSandbox != nil {
		drv.SetSandbox(activeSandbox)
		mgr.SetSandbox(activeSandbox)
	}
	orch, err := orchestrator.New(orchestrator.Config{
		WakeQueue:                wakeQueueConfig(cfg.Orchestrator),
		Store:                    dstore,
		Driver:                   drv,
		WorkspaceStore:           wsStore,
		BundleStore:              bundleStore,
		PlaceholderLedger:        placeholderLedger,
		RemoteDrivers:            remoteDriverCfgs,
		DefaultRemoteDriver:      strings.TrimSpace(cfg.Sandbox.DefaultDriver),
		DefaultRemoteSpec:        strings.TrimSpace(cfg.Sandbox.DefaultSpec),
		RemoteIdleTimeout:        remoteIdleTimeout,
		DisableRemoteIdleTimeout: disableRemoteIdle,
		SleepTiers:               append([]string(nil), cfg.Sandbox.Sleep.Tiers...),
		SleepResumeTimeout:       sleepResumeTimeout,
		SleepColdAfter:           sleepColdAfter,
		SleepHotMaxBytes:         sleepHotMaxBytes,
		SleepHotMaxCount:         cfg.Sandbox.Sleep.HotMaxPerNode,
		SleepAdvertMaxAge:        sleepAdvertMaxAge,
		SleepDemoteTimeout:       sleepDemoteTimeout,
		SleepAllowFSCKRecovery:   cfg.Sandbox.Sleep.AllowFSCKRecovery,
		OrphanScanInterval:       orphanScanInterval,
		DisableOrphanScan:        disableOrphanScan,
		OrphanGracePeriod:        orphanGracePeriod,
		MemoryRootDir:            filepath.Join(cfg.DataDir, "agent-memory"),
		Provider:                 prov,
		SpecIndex:                mgr.SpecIndex(),
		Descriptors:              mgr.DescriptorCatalog(),
		RuntimeIsolation:         runtimeIso,
		DailyBudgetUSD:           cfg.DailyBudgetUSD,
		AllowUntrackedCost:       cfg.AllowUntrackedCost,
		DefaultModel:             cfg.Model,
		OnParentInboxEnqueued:    func(id string) { _ = mgr.ReconcileAgentPendingInbox(id) },
		OnSessionEnded:           func(sid string) { ingestTokens.RevokeSession(sid) },
	})
	if err != nil {
		return err
	}
	mgr.SetCrossHarnessSpawner(func(ctx context.Context, req tools.CrossHarnessWorkerReq) (tools.CrossHarnessWorkerResp, error) {
		specRef := strings.TrimSpace(req.SpecRef)
		if specRef == "" {
			specRef = "worker"
		}
		senderPrincipal := strings.TrimSpace(req.SenderPrincipal)
		if senderPrincipal == "" {
			if pid := strings.TrimSpace(req.ParentID); pid != "" {
				senderPrincipal = "agent:" + pid
			}
		}
		res, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID:              req.ID,
			Name:            req.Title,
			SpecRef:         specRef,
			Harness:         req.Harness,
			ParentID:        req.ParentID,
			WorkDir:         req.Cwd,
			BudgetUSD:       req.BudgetUSD,
			Prompt:          req.Prompt,
			OwnerPrincipal:  req.OwnerPrincipal,
			SenderID:        req.ParentID,
			SenderPrincipal: senderPrincipal,
		})
		if err != nil {
			return tools.CrossHarnessWorkerResp{}, err
		}
		return tools.CrossHarnessWorkerResp{
			AgentID:        res.Detail.Agent.ID,
			Harness:        res.Detail.Agent.Harness,
			SpecPin:        res.SpecPin,
			FoundingTaskID: res.FoundingTaskID,
		}, nil
	})
	mgr.SetRemoteCheckCmdRunner(func(ctx context.Context, agentID, checkCmd string) (string, int, error) {
		res, err := orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID:        agentID,
			Actor:          "scheduler",
			ActorPrincipal: "system",
			Command:        checkCmd,
			TimeoutSec:     30,
		})
		if err != nil {
			return "", -1, err
		}
		out := strings.TrimSpace(res.Stdout)
		if s := strings.TrimSpace(res.Stderr); s != "" {
			if out != "" {
				out += "\n" + s
			} else {
				out = s
			}
		}
		return out, res.ExitCode, nil
	})
	orch.Start(serveCtx)
	defer orch.Stop()

	ingestSrv := c9ingest.NewServer(c9ingest.Config{
		SocketPath:             cfg.IngestSocketPath,
		ControlPlaneSocketPath: cfg.SocketPath,
		Tokens:                 ingestTokens,
		Recorder: c9ingest.EventRecorderFunc(func(_ context.Context, ev adapter.Event) error {
			return mgr.RecordUntrustedTrajectoryEvent(ev)
		}),
	})
	if err := ingestSrv.StartUnixSocket(); err != nil {
		return err
	}
	defer ingestSrv.Close()

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetDataDirLockHeld(true)
	apiSrv.SetOrchestrator(orch)
	apiSrv.SetAuthToken(cfg.AuthToken)
	if cfg.AILab.TrustedGatewayUID >= 0 {
		apiSrv.SetTrustedGatewayUID(cfg.AILab.TrustedGatewayUID)
	}
	apiSrv.SetIngestTokenChecker(ingestTokens.IsKnownToken)
	apiSrv.SetIngestTokenLister(ingestTokens.ActiveTokens)
	apiSrv.SetYokeVersion(version)
	cfgEnvPath := config.DefaultEnvPath()
	if strings.TrimSpace(*cfgPath) != "" {
		cfgEnvPath = filepath.Join(filepath.Dir(strings.TrimSpace(*cfgPath)), "env")
	}
	apiSrv.SetExportEnvFilePath(cfgEnvPath)

	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		return err
	}
	disableTCPWeb := *noWeb || strings.EqualFold(strings.TrimSpace(cfg.ListenAddr), "none")
	if disableTCPWeb {
		apiSrv.SetUnixHandler(webSrv.UnixHandler())
	}
	if err := apiSrv.StartUnixSocket(); err != nil {
		return err
	}
	defer apiSrv.Close()

	if !disableTCPWeb {
		if err := webSrv.Start(); err != nil {
			return err
		}
		defer webSrv.Close()
		if w := web.ListenWarning(cfg); w != "" {
			fmt.Fprintln(os.Stderr, w)
		}
		fmt.Printf("⚡ YOKE server listening:\n  Web UI   : http://%s\n  API Sock : %s\n  Ingest   : %s\n  Data Dir : %s\n", cfg.ListenAddr, cfg.SocketPath, cfg.IngestSocketPath, cfg.DataDir)
	} else {
		fmt.Printf("⚡ YOKE-LAB server listening (Unix-only, no TCP):\n  API+UI   : %s\n  Ingest   : %s\n  Data Dir : %s\n", cfg.SocketPath, cfg.IngestSocketPath, cfg.DataDir)
	}

	<-serveCtx.Done()
	fmt.Println("\nShutting down YOKE cleanly...")
	return nil
}

func cmdACP(args []string) error {
	fs := flag.NewFlagSet("yoke acp", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to config.toml")
	cwd := fs.String("cwd", "", "Default workspace directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	prov := provider.NewRouter(cfg)
	srv := acp.NewServer(cfg, prov, *cwd, os.Stdout)
	return srv.Serve(context.Background(), os.Stdin)
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("yoke install", flag.ContinueOnError)
	userMode := fs.Bool("user", true, "Install systemd --user unit (pass --user=false for /etc/systemd/system)")
	listen := fs.String("listen", "", "Override Web UI listen address in config.toml")
	dryRun := fs.Bool("dry-run", false, "Print generated systemd unit without writing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := install.Install(install.Options{
		UserMode:   *userMode,
		ListenAddr: *listen,
		DryRun:     *dryRun,
	})
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Print(res)
	} else {
		fmt.Printf("Installed & enabled daemon service: %s\n", res)
	}
	return nil
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("yoke uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "Also delete ~/.local/share/yoke and ~/.config/yoke")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := install.Uninstall(*purge); err != nil {
		return err
	}
	if *purge {
		fmt.Println("✓ Stopped YOKE service and purged ~/.local/share/yoke + ~/.config/yoke.")
	} else {
		fmt.Println("✓ Stopped & removed YOKE background service (session DBs & ~/yoke/bots preserved; pass --purge to delete data).")
	}
	return nil
}

func hostLabel(serverURL string) string {
	if serverURL != "" {
		if u, err := url.Parse(serverURL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
		return serverURL
	}
	host, _ := os.Hostname()
	return host
}

func writeSessionsTable(w io.Writer, host string, rows []store.SessionIndexRow, ext []discovery.ExternalSession, includeHeadless bool) {
	fmt.Fprintf(w, "%-22s %-10s %-12s %-6s %-10s %s\n", "ID", "KIND", "STATUS", "RUNS", "COST", "TITLE / BRANCH")
	for _, r := range rows {
		tb := sanitizeForTerminal(r.Title)
		if r.WorktreeBranch != "" {
			tb += " [" + sanitizeForTerminal(r.WorktreeBranch) + "]"
		}
		fmt.Fprintf(w, "%-22s %-10s %-12s %-6d $%-9.4f %s\n", sanitizeForTerminal(r.ID), r.Kind, r.ActiveStatus, r.TotalRuns, r.TotalCostUSD, tb)
	}
	if !includeHeadless {
		return
	}
	for _, e := range ext {
		if !e.Headless {
			continue
		}
		label := e.Name
		if label == "" {
			if e.Cwd != "" {
				label = filepath.Base(e.Cwd)
			} else {
				label = e.ID
			}
		}
		fmt.Fprintf(w, "%-22s %-10s %-12s %-6s %-10s %s\n", sanitizeForTerminal("cc:"+host+":"+e.ID), sanitizeForTerminal(e.Harness), "headless", "-", "-", sanitizeForTerminal(label))
	}
}

func cmdSessions(args []string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()

	// Allow `yoke sessions attach <id> [--inline] [--keep-awake] [--socket <path>]` to connect directly
	// to an explicit Unix socket without triggering EnsureDaemonRunning.
	// If <id> belongs to a managed agent (including an owning ses_ ID), automatically route to managed-agent attach!
	if len(args) > 0 && args[0] == "attach" {
		fs := flag.NewFlagSet("sessions attach", flag.ContinueOnError)
		inline := fs.Bool("inline", false, "Use scrollback-preserving inline attach instead of full-screen split TUI")
		keepAwake := fs.Bool("keep-awake", false, "Hold TTL keep-awake lease while attached to a managed agent")
		sockFlag := fs.String("socket", "", "Connect directly to C5 API Unix socket path")
		pos, flagArgs := splitPositionalAndFlags(args[1:], map[string]bool{"inline": true, "keep-awake": true})
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
			return errors.New("usage: yoke sessions attach <id> [--inline] [--keep-awake] [--socket <path>]")
		}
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

	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}

	if len(args) == 0 || args[0] == "list" || args[0] == "ls" {
		fs := flag.NewFlagSet("sessions list", flag.ContinueOnError)
		all := fs.Bool("all", false, "Include archived sessions")
		asJSON := fs.Bool("json", false, "Output JSON (alias for --format json)")
		format := fs.String("format", "table", "Output format: table|json|jump")
		allHosts := fs.Bool("all-hosts", false, "With --format jump: also query every [[remote_servers]] entry")
		includeHeadless := fs.Bool("headless", false, "Include headless external sessions (status headless, no tmux target)")
		if len(args) > 0 {
			if err := fs.Parse(args[1:]); err != nil {
				return err
			}
		}
		outFmt := *format
		if *asJSON {
			outFmt = "json"
		}
		if outFmt == "jump" {
			host := hostLabel(cfg.Server)
			localSrc := jumpfeed.Source{Host: host, Client: cli}
			if cfg.Server == "" {
				if panes, perr := (topology.ExecTmuxCollector{}).ListPanes(ctx); perr == nil {
					localSrc.PaneLocations = jumpfeed.PaneLocationsFromPanes(panes)
				}
			}
			srcs := []jumpfeed.Source{localSrc}
			if *allHosts {
				for _, rs := range cfg.RemoteServers {
					name := rs.Name
					if name == "" {
						name = hostLabel(rs.URL)
					}
					srcs = append(srcs, jumpfeed.Source{Host: name, Client: api.NewRemoteClient(rs.URL, rs.Token())})
				}
			}
			lines, errs := jumpfeed.Collect(ctx, srcs, 3*time.Second, jumpfeed.Options{
				IncludeHeadless:     *includeHeadless,
				EnrichPaneLocations: true,
			})
			for _, l := range lines {
				fmt.Println(l.String())
			}
			for h, e := range errs {
				fmt.Fprintf(os.Stderr, "yoke: %s: %v\n", h, e)
			}
			return nil
		}
		if outFmt != "table" && outFmt != "json" {
			return fmt.Errorf("unknown format %q (expected table|json|jump)", outFmt)
		}
		rows, err := cli.ListSessions(ctx, *all)
		if err != nil {
			return err
		}
		if outFmt == "json" {
			b, _ := json.MarshalIndent(rows, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		var ext []discovery.ExternalSession
		if *includeHeadless {
			var extErr error
			ext, extErr = cli.ListExternalSessions(ctx)
			if extErr != nil {
				fmt.Fprintf(os.Stderr, "yoke: external sessions: %v\n", extErr)
			}
		}
		writeSessionsTable(os.Stdout, hostLabel(cfg.Server), rows, ext, *includeHeadless)
		return nil
	}

	switch args[0] {
	case "status":
		st, err := cli.Status(ctx)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return nil

	case "create":
		fs := flag.NewFlagSet("sessions create", flag.ContinueOnError)
		id := fs.String("id", "", "Session ID slug")
		title := fs.String("title", "", "Session title")
		kind := fs.String("kind", "", "Session kind (standard|worker|bot)")
		parent := fs.String("parent", "", "Parent session ID (required when --kind worker)")
		cwd := fs.String("cwd", "", "Working directory")
		tmpl := fs.String("template", "", "Bot template (e.g. chief-of-staff)")
		model := fs.String("model", "", "Model override (e.g. gemini-4-neon)")
		effort := fs.String("effort", "", "Thinking effort (minimal|low|medium|high|xhigh)")
		pin := fs.Bool("pin", false, "Pin session in sidebar")
		wt := fs.Bool("worktree", false, "Create isolated git worktree")
		prompt := fs.String("prompt", "", "Initial prompt")
		depth := fs.Int("depth", 0, "Max nesting depth for in-session subagents (root=0, default 3)")
		agents := fs.Int("agents", 0, "Max concurrently running in-session agents (default 4)")
		leaf := fs.Int("leaf", 0, "Max concurrent leaf OS tool calls (default 8)")
		maxRounds := fs.Int("max-rounds", 0, "Max tool rounds per turn (default 1024)")
		timeoutSec := fs.Int("timeout", 0, "Provider timeout seconds (default 600)")
		maxOutput := fs.Int("max-output", 0, "Max output tokens (default 65536)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var parsedKind store.SessionKind
		if k := strings.ToLower(strings.TrimSpace(*kind)); k != "" {
			switch store.SessionKind(k) {
			case store.KindStandard, store.KindWorker, store.KindBot:
				parsedKind = store.SessionKind(k)
			default:
				return fmt.Errorf("invalid --kind %q (expected standard|worker|bot)", *kind)
			}
		}
		parentID := strings.TrimSpace(*parent)
		if parsedKind == store.KindWorker && parentID == "" {
			return fmt.Errorf("--parent is required when --kind worker")
		}
		if parentID != "" {
			if _, err := cli.InspectSession(ctx, parentID, 1); err != nil {
				return fmt.Errorf("parent session %q not found: %w", parentID, err)
			}
		}
		workDir := *cwd
		if workDir == "" {
			workDir, _ = os.Getwd()
		}
		t := *title
		if t == "" {
			if *tmpl != "" {
				t = *tmpl
			} else {
				t = filepath.Base(workDir)
			}
		}
		var pinPtr *bool
		if *pin {
			v := true
			pinPtr = &v
		}
		meta, err := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
			ID:                 *id,
			Title:              t,
			Kind:               parsedKind,
			ParentSessionID:    parentID,
			Template:           *tmpl,
			Cwd:                workDir,
			Model:              *model,
			Effort:             *effort,
			Pinned:             pinPtr,
			Worktree:           *wt,
			InitialPrompt:      *prompt,
			MaxDepth:           *depth,
			MaxAgents:          *agents,
			MaxLeafTools:       *leaf,
			MaxToolRounds:      *maxRounds,
			ProviderTimeoutSec: *timeoutSec,
			MaxOutputTokens:    *maxOutput,
		})
		if err != nil {
			if *tmpl != "" && strings.Contains(err.Error(), "api.sock") {
				_, serr := templates.Stamp(*tmpl, workDir)
				if serr == nil {
					fmt.Printf("Stamped template %q in %s (start `yoke serve` to register session & schedules)\n", *tmpl, workDir)
					return nil
				}
			}
			return err
		}
		if det, ierr := cli.InspectSession(ctx, meta.ID, 1); ierr == nil {
			fmt.Printf("Created session %s (kind=%s, pinned=%v, model=%s, effort=%s, cwd=%s, branch=%s)\n  SQLite limits: depth=%d agents=%d leaf=%d max_rounds=%d timeout=%ds max_output=%d\n",
				meta.ID, meta.Kind, meta.Pinned, det.Config.Model, det.Config.Effort, meta.Cwd, meta.WorktreeBranch,
				det.Config.MaxDepth, det.Config.MaxAgents, det.Config.MaxLeafTools, det.Config.MaxToolRounds, det.Config.ProviderTimeoutSec, det.Config.MaxOutputTokens)
			return nil
		}
		fmt.Printf("Created session %s (kind=%s, cwd=%s, branch=%s)\n", meta.ID, meta.Kind, meta.Cwd, meta.WorktreeBranch)
		return nil

	case "send":
		fs := flag.NewFlagSet("sessions send", flag.ContinueOnError)
		steer := fs.Bool("steer", false, "Steer at next step of active run")
		park := fs.Bool("message", false, "Park message without starting run")
		followUp := fs.Bool("follow-up", false, "Queue follow-up turn (default)")
		// Support flags either before or after positional <id> <text>
		var pos []string
		var flagArgs []string
		for i := 1; i < len(args); i++ {
			a := args[i]
			if strings.HasPrefix(a, "-") {
				flagArgs = append(flagArgs, a)
				if (a == "-tail" || a == "--tail") && i+1 < len(args) {
					i++
					flagArgs = append(flagArgs, args[i])
				}
			} else {
				pos = append(pos, a)
			}
		}
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 2 {
			return errors.New("usage: yoke sessions send <id> <message> [--follow-up | --steer | --message]")
		}
		_ = *followUp
		mode := store.DeliveryFollowUp
		if *steer {
			mode = store.DeliverySteer
		} else if *park {
			mode = store.DeliveryPark
		}
		msg := strings.Join(pos[1:], " ")
		if err := cli.Submit(ctx, pos[0], mode, "cli", msg); err != nil {
			return err
		}
		fmt.Printf("Submitted (%s) to %s\n", mode, pos[0])
		return nil

	case "inspect":
		fs := flag.NewFlagSet("sessions inspect", flag.ContinueOnError)
		tail := fs.Int("tail", 10, "Number of tail messages")
		asJSON := fs.Bool("json", false, "Output JSON")
		var pos []string
		var flagArgs []string
		for i := 1; i < len(args); i++ {
			a := args[i]
			if strings.HasPrefix(a, "-") {
				flagArgs = append(flagArgs, a)
				if (a == "-tail" || a == "--tail") && i+1 < len(args) {
					i++
					flagArgs = append(flagArgs, args[i])
				}
			} else {
				pos = append(pos, a)
			}
		}
		_ = fs.Parse(flagArgs)
		if len(pos) < 1 {
			return errors.New("usage: yoke sessions inspect <id> [--tail N] [--json]")
		}
		res, err := cli.InspectSession(ctx, pos[0], *tail)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeInspectText(os.Stdout, res)
		return nil

	case "resume":
		if len(args) < 2 {
			return errors.New("usage: yoke sessions resume <id>")
		}
		return cli.Resume(ctx, args[1])

	case "cancel":
		if len(args) < 2 {
			return errors.New("usage: yoke sessions cancel <id>")
		}
		return cli.Cancel(ctx, args[1])

	case "compact":
		if len(args) < 2 {
			return errors.New("usage: yoke sessions compact <id>")
		}
		return cli.Compact(ctx, args[1], "")

	case "archive":
		if len(args) < 2 {
			return errors.New("usage: yoke sessions archive <id>")
		}
		return cli.Archive(ctx, args[1])

	case "export":
		return cmdSessionsExport(ctx, cli, args[1:])

	case "import":
		return cmdSessionsImport(ctx, cli, args[1:])

	case "schedule":
		return cmdSchedule(ctx, cli, args[1:])

	default:
		return fmt.Errorf("unknown sessions subcommand %q", args[0])
	}
}

func writeInspectText(w io.Writer, res api.InspectResponse) {
	fmt.Fprintf(w, "Session: %s (%s) | kind=%s | state=%s (settled=%v) | pinned=%v | unread=%v\nModel: %s (%s) | CWD: %s\nUsage: runs=%d | in=%d | out=%d | cache_read=%d | cost=$%.4f\nLimits: depth=%d | agents=%d | leaf=%d | max_rounds=%d | timeout=%ds | max_output=%d\nCompaction: mode=%s | tokens=%d | pct=%d%% -> Effective: %dk (out of %dk window)\n",
		sanitizeForTerminal(res.Session.ID), sanitizeForTerminal(res.Session.Title), res.Session.Kind, res.Derived.UIState, res.Derived.IsSettled, res.Session.Pinned, res.Session.Unread,
		sanitizeForTerminal(res.Config.Model), sanitizeForTerminal(res.Config.Effort), sanitizeForTerminal(res.Session.Cwd),
		res.Usage.TotalRuns, res.Usage.InputTokens, res.Usage.OutputTokens, res.Usage.CachedTokens, res.Usage.TotalCostUSD,
		res.Config.MaxDepth, res.Config.MaxAgents, res.Config.MaxLeafTools, res.Config.MaxToolRounds, res.Config.ProviderTimeoutSec, res.Config.MaxOutputTokens,
		res.Config.CompactMode, res.Config.CompactTokens, res.Config.CompactPercent, res.EffectiveCompact/1000, (res.ContextWindow+500)/1000)
	if len(res.FailedRuns) > 0 {
		ids := make([]string, 0, len(res.FailedRuns))
		for id := range res.FailedRuns {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		fmt.Fprintln(w, "Failed runs:")
		for _, id := range ids {
			fmt.Fprintf(w, "  %s: %s\n", sanitizeForTerminal(id), sanitizeForTerminal(res.FailedRuns[id]))
		}
	}
	for _, m := range res.Messages {
		fmt.Fprintf(w, "\n[%s @ %s]\n", sanitizeForTerminal(strings.ToUpper(m.Role)), sanitizeForTerminal(m.CreatedAt))
		for _, p := range m.Parts {
			if p.FunctionCall != nil {
				fmt.Fprintf(w, "  -> %s(%s)\n", sanitizeForTerminal(p.FunctionCall.Name), sanitizeForTerminal(string(p.FunctionCall.Args)))
			} else if p.FunctionResponse != nil {
				fmt.Fprintf(w, "  <- %s: %s\n", sanitizeForTerminal(p.FunctionResponse.Name), sanitizeForTerminal(fmt.Sprintf("%v", p.FunctionResponse.Response["output"])))
			} else if !p.Thought && p.Text != "" {
				fmt.Fprintln(w, sanitizeForTerminal(p.Text))
			}
		}
	}
}

func cmdSchedule(ctx context.Context, cli *api.Client, args []string) error {
	if len(args) == 0 || args[0] == "list" || args[0] == "ls" {
		sid := ""
		if len(args) > 1 {
			sid = args[1]
		}
		list, err := cli.ListSchedules(ctx, sid)
		if err != nil {
			return err
		}
		fmt.Printf("%-14s %-16s %-16s %-8s %-7s %s\n", "ID", "SESSION", "NAME", "EVERY", "TARGET", "LAST STATUS")
		for _, sc := range list {
			fmt.Printf("%-14s %-16s %-16s %-8s %-7s %s\n",
				sc.ID, sc.SessionID, sc.Name, fmt.Sprintf("%ds", sc.EverySec), sc.TargetMode, sc.LastStatus)
		}
		return nil
	}

	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("schedule add", flag.ContinueOnError)
		name := fs.String("name", "heartbeat", "Schedule name")
		every := fs.String("every", "15m", "Cadence duration >= 5m (e.g. 15m, 2h)")
		hours := fs.String("hours", "", "Active hours window (e.g. 08:00-23:00)")
		checkCmd := fs.String("check", "", "Shell pre-check command (empty stdout = 0 tokens)")
		target := fs.String("target", "fresh", "Target mode: fresh | main")
		prompt := fs.String("prompt", "", "Prompt when triggered")
		var pos []string
		var flagArgs []string
		for i := 1; i < len(args); i++ {
			a := args[i]
			if strings.HasPrefix(a, "-") {
				flagArgs = append(flagArgs, a)
				if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
					flagArgs = append(flagArgs, args[i])
				}
			} else {
				pos = append(pos, a)
			}
		}
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if len(pos) < 1 {
			return errors.New("usage: yoke sessions schedule add <session-id> --name NAME --every 15m [--hours 08:00-22:00] [--check CMD] [--target fresh|main] [--prompt TEXT]")
		}
		dur, err := time.ParseDuration(*every)
		if err != nil {
			return fmt.Errorf("invalid --every duration %q: %w", *every, err)
		}
		sec := int(dur.Seconds())
		if sec < 300 {
			sec = 300
		}
		sc, err := cli.AddSchedule(ctx, store.Schedule{
			SessionID:   pos[0],
			Name:        *name,
			EverySec:    sec,
			HoursWindow: *hours,
			CheckCmd:    *checkCmd,
			TargetMode:  *target,
			Prompt:      *prompt,
			Enabled:     true,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Added schedule %s on session %s (every %ds -> %s)\n", sc.ID, sc.SessionID, sc.EverySec, sc.TargetMode)
		return nil

	case "rm", "delete":
		if len(args) < 2 {
			return errors.New("usage: yoke sessions schedule rm <schedule-id>")
		}
		return cli.DeleteSchedule(ctx, args[1])

	default:
		return fmt.Errorf("unknown schedule subcommand %q", args[0])
	}
}
