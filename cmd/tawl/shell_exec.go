package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/orchestrator"
)

type agentExecCLIOpts struct {
	raw       bool
	asJSON    bool
	timeout   time.Duration
	cwd       string
	maxOutput int
}

// parseAgentExecArgs parses `tawl agents exec <exact-target> [flags] [--] <cmd...>`.
// Everything after `--` (or after `<target>` once non-flag command args start) is passed
// verbatim as command argv without flag re-interpretation.
func parseAgentExecArgs(args []string) (target string, opts agentExecCLIOpts, cmdArgs []string, err error) {
	beforeDash := args
	var afterDash []string
	hasDash := false
	for i, a := range args {
		if a == "--" {
			beforeDash = args[:i]
			afterDash = args[i+1:]
			hasDash = true
			break
		}
	}

	var flagArgs []string
	var inlineCmd []string
	valueFlags := map[string]bool{
		"timeout":    true,
		"cwd":        true,
		"max-output": true,
	}
	boolFlags := map[string]bool{
		"raw":  true,
		"json": true,
	}

	for i := 0; i < len(beforeDash); i++ {
		a := beforeDash[i]
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			name := strings.TrimLeft(a, "-")
			eqName := name
			hasEq := false
			if k, _, ok := strings.Cut(name, "="); ok {
				eqName = k
				hasEq = true
			}
			if boolFlags[eqName] {
				flagArgs = append(flagArgs, a)
				continue
			}
			if valueFlags[eqName] {
				flagArgs = append(flagArgs, a)
				if !hasEq && i+1 < len(beforeDash) {
					i++
					flagArgs = append(flagArgs, beforeDash[i])
				}
				continue
			}
			// Unknown flag before `--`: if we already have target and no `--`, treat remaining as cmdArgs;
			// otherwise let FlagSet report the invalid flag cleanly.
			if target != "" && !hasDash {
				inlineCmd = beforeDash[i:]
				break
			}
			flagArgs = append(flagArgs, a)
			continue
		}
		if target == "" {
			target = strings.TrimSpace(a)
			continue
		}
		inlineCmd = beforeDash[i:]
		break
	}

	fs := flag.NewFlagSet("agents exec", flag.ContinueOnError)
	rawFlag := fs.Bool("raw", false, "Output raw stdout/stderr without terminal escape sanitization")
	asJSON := fs.Bool("json", false, "Output structured JSON (preserves raw JSON-escaped strings)")
	timeout := fs.Duration("timeout", orchestrator.DefaultExecTimeout, "Command execution timeout (max 10m)")
	cwd := fs.String("cwd", "", "Working directory relative to the agent sandbox workspace")
	maxOut := fs.Int("max-output", 0, "Maximum captured output bytes per stream (default 256 KiB)")
	if ferr := fs.Parse(flagArgs); ferr != nil {
		return "", opts, nil, ferr
	}

	opts = agentExecCLIOpts{
		raw:       *rawFlag,
		asJSON:    *asJSON,
		timeout:   *timeout,
		cwd:       strings.TrimSpace(*cwd),
		maxOutput: *maxOut,
	}
	if len(inlineCmd) > 0 && len(afterDash) > 0 {
		cmdArgs = append(inlineCmd, afterDash...)
	} else if len(afterDash) > 0 {
		cmdArgs = afterDash
	} else {
		cmdArgs = inlineCmd
	}

	if target == "" || len(cmdArgs) == 0 {
		return "", opts, nil, fmt.Errorf("usage: tawl agents exec <exact-target> [--raw] [--timeout 10m] [--cwd DIR] [--max-output N] [--json] -- <cmd...>")
	}
	return target, opts, cmdArgs, nil
}

func runAgentExec(ctx context.Context, cli *api.Client, args []string, stdout, stderr io.Writer) error {
	target, opts, cmdArgs, err := parseAgentExecArgs(args)
	if err != nil {
		return err
	}

	req := orchestrator.ExecAgentRequest{
		Actor:          "cli",
		Cwd:            opts.cwd,
		MaxOutputBytes: opts.maxOutput,
	}
	if opts.timeout > 0 {
		sec := int((opts.timeout + time.Second - 1) / time.Second)
		if sec < 1 {
			sec = 1
		}
		req.TimeoutSec = sec
	}
	if len(cmdArgs) == 1 {
		req.Command = cmdArgs[0]
	} else {
		req.Argv = cmdArgs
	}

	res, err := cli.ExecAgent(ctx, target, req)
	if err != nil {
		return err
	}

	if opts.asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
	} else {
		if res.ActiveTurnWarning != "" {
			_, _ = fmt.Fprintln(stderr, sanitizeForTerminal(res.ActiveTurnWarning))
		}
		if opts.raw {
			if res.Stdout != "" {
				_, _ = io.WriteString(stdout, res.Stdout)
			}
			if res.Stderr != "" {
				_, _ = io.WriteString(stderr, res.Stderr)
			}
		} else {
			if res.Stdout != "" {
				_, _ = io.WriteString(stdout, sanitizeForTerminal(res.Stdout))
			}
			if res.Stderr != "" {
				_, _ = io.WriteString(stderr, sanitizeForTerminal(res.Stderr))
			}
		}
	}

	if res.ExitCode != 0 {
		return &exitError{code: res.ExitCode, silent: true}
	}
	return nil
}

func parseShellLeaseTTL(flagVal time.Duration) time.Duration {
	if flagVal > 0 {
		return flagVal
	}
	raw := strings.TrimSpace(os.Getenv("TAWL_SHELL_LEASE_TTL"))
	if raw == "" {
		return 0
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return 0
}

// runAgentShell opens an interactive PTY shell to a remote agent through the daemon API.
// Note: interactive PTY shell passes raw terminal bytes through by design (unlike `agents exec`
// and TUI `!<cmd>`, which sanitize ANSI/OSC/bidi sequences by default).
func runAgentShell(ctx context.Context, cli *api.Client, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{})
	fs := flag.NewFlagSet("agents shell", flag.ContinueOnError)
	colsFlag := fs.Int("cols", 0, "Initial terminal columns (1..500; defaults to local TTY width or 80)")
	rowsFlag := fs.Int("rows", 0, "Initial terminal rows (1..200; defaults to local TTY height or 24)")
	shellBin := fs.String("shell", "", "Shell binary to launch inside the remote sandbox (default /bin/sh)")
	cwdFlag := fs.String("cwd", "", "Working directory relative to the agent sandbox workspace")
	leaseTTLFlag := fs.Duration("lease-ttl", 0, "Keep-awake heartbeat lease TTL (default 30s; env TAWL_SHELL_LEASE_TTL)")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: tawl agents shell <exact-target> [--cols N] [--rows N] [--shell /bin/sh] [--cwd DIR] [--lease-ttl 30s]")
		_, _ = fmt.Fprintln(stderr, "Opens an interactive PTY inside a remote agent's sandbox through the daemon.")
		_, _ = fmt.Fprintln(stderr, "Note: interactive PTY output passes raw terminal bytes through; use `tawl agents exec` for sanitized output.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) < 1 || strings.TrimSpace(pos[0]) == "" {
		return fmt.Errorf("usage: tawl agents shell <exact-target> [--cols N] [--rows N] [--shell /bin/sh] [--cwd DIR] [--lease-ttl 30s]")
	}
	target := strings.TrimSpace(pos[0])

	inFile, inIsFile := stdin.(*os.File)
	outFile, outIsFile := stdout.(*os.File)
	isTTY := inIsFile && term.IsTerminal(int(inFile.Fd()))

	cols := *colsFlag
	rows := *rowsFlag
	if cols == 0 || rows == 0 {
		var tCols, tRows int
		if outIsFile && term.IsTerminal(int(outFile.Fd())) {
			if c, r, err := term.GetSize(int(outFile.Fd())); err == nil && c > 0 && r > 0 {
				tCols, tRows = c, r
			}
		} else if isTTY {
			if c, r, err := term.GetSize(int(inFile.Fd())); err == nil && c > 0 && r > 0 {
				tCols, tRows = c, r
			}
		}
		if cols == 0 {
			if tCols > 0 {
				cols = tCols
			} else {
				cols = orchestrator.DefaultShellCols
			}
		}
		if rows == 0 {
			if tRows > 0 {
				rows = tRows
			} else {
				rows = orchestrator.DefaultShellRows
			}
		}
	}

	openReq := api.ShellOpenRequest{
		Actor: "cli",
		Cwd:   strings.TrimSpace(*cwdFlag),
		Cols:  cols,
		Rows:  rows,
	}
	if shBin := strings.TrimSpace(*shellBin); shBin != "" {
		openReq.Argv = []string{shBin}
	}
	if lttl := parseShellLeaseTTL(*leaseTTLFlag); lttl > 0 {
		openReq.LeaseTTLMS = int(lttl.Milliseconds())
	}

	shellCtx, cancelShell := context.WithCancel(ctx)
	defer cancelShell()

	stream, err := cli.OpenAgentShell(shellCtx, target, openReq)
	if err != nil {
		return err
	}
	defer stream.Close()

	if stream.Ready.ActiveTurnWarning != "" {
		_, _ = fmt.Fprintln(stderr, sanitizeForTerminal(stream.Ready.ActiveTurnWarning))
	}

	var oldTermState *term.State
	var restoreOnce sync.Once
	restoreTerminal := func() {
		restoreOnce.Do(func() {
			if oldTermState != nil && inIsFile {
				_ = term.Restore(int(inFile.Fd()), oldTermState)
			}
		})
	}
	if isTTY {
		if st, rerr := term.MakeRaw(int(inFile.Fd())); rerr == nil {
			oldTermState = st
		}
	}
	defer restoreTerminal()

	stopBg := make(chan struct{})
	var stopBgOnce sync.Once
	closeStopBg := func() {
		stopBgOnce.Do(func() { close(stopBg) })
	}

	// Lease heartbeat goroutine renews the daemon TTL lease while connected.
	leaseTTL := time.Duration(stream.Ready.LeaseTTLMS) * time.Millisecond
	if leaseTTL <= 0 {
		leaseTTL = orchestrator.DefaultShellLeaseTTL
	}
	hbInterval := leaseTTL / 3
	if hbInterval < 150*time.Millisecond {
		hbInterval = 150 * time.Millisecond
	}
	if hbInterval > 10*time.Second {
		hbInterval = 10 * time.Second
	}

	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopBg:
				return
			case <-shellCtx.Done():
				return
			case <-ticker.C:
				if err := stream.SendHeartbeat(); err != nil {
					return
				}
			}
		}
	}()

	// Forward SIGWINCH terminal resize events when attached to a local TTY.
	if isTTY {
		sigWinch := make(chan os.Signal, 2)
		signal.Notify(sigWinch, syscall.SIGWINCH)
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			defer signal.Stop(sigWinch)
			sizeFD := int(inFile.Fd())
			if outIsFile && term.IsTerminal(int(outFile.Fd())) {
				sizeFD = int(outFile.Fd())
			}
			for {
				select {
				case <-stopBg:
					return
				case <-shellCtx.Done():
					return
				case <-sigWinch:
					if c, r, serr := term.GetSize(sizeFD); serr == nil && c > 0 && r > 0 {
						_ = stream.SendResize(c, r)
					}
				}
			}
		}()
	}

	// Graceful SIGTERM triggers clean daemon shell close + verified snapshot.
	sigTerm := make(chan os.Signal, 1)
	signal.Notify(sigTerm, syscall.SIGTERM)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		defer signal.Stop(sigTerm)
		select {
		case <-stopBg:
			return
		case <-shellCtx.Done():
			return
		case <-sigTerm:
			_ = stream.SendClose()
		}
	}()

	// Stdin pump forwards raw keystrokes/bytes to the daemon PTY stream.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := stdin.Read(buf)
			if n > 0 {
				if serr := stream.SendStdin(buf[:n]); serr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Receive loop writes raw PTY output bytes to stdout and warnings/errors to stderr.
	var exitFrame *api.ShellFrame
	for {
		f, rerr := stream.Recv()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			restoreTerminal()
			closeStopBg()
			bgWG.Wait()
			return fmt.Errorf("shell stream error: %w", rerr)
		}
		switch f.Type {
		case "stdout":
			if f.DataB64 != "" {
				raw, derr := base64.StdEncoding.DecodeString(f.DataB64)
				if derr == nil && len(raw) > 0 {
					_, _ = stdout.Write(raw)
				}
			}
		case "warning":
			msg := sanitizeForTerminal(f.Message)
			if oldTermState != nil {
				_, _ = fmt.Fprintf(stderr, "\r\n%s\r\n", msg)
			} else {
				_, _ = fmt.Fprintln(stderr, msg)
			}
		case "error":
			msg := sanitizeForTerminal(f.Error)
			if oldTermState != nil {
				_, _ = fmt.Fprintf(stderr, "\r\ntawl shell error: %s\r\n", msg)
			} else {
				_, _ = fmt.Fprintf(stderr, "tawl shell error: %s\n", msg)
			}
		case "exit":
			cp := f
			exitFrame = &cp
			goto finished
		}
	}

finished:
	restoreTerminal()
	closeStopBg()
	_ = stream.Close()
	bgWG.Wait()

	if exitFrame != nil {
		switch exitFrame.Reason {
		case "idle_timeout":
			_, _ = fmt.Fprintln(stderr, "Shell closed due to idle timeout.")
		case "lease_expired":
			_, _ = fmt.Fprintln(stderr, "Shell closed due to keep-awake lease expiry.")
		case "slow_client":
			_, _ = fmt.Fprintln(stderr, "Shell closed: client too slow to consume PTY output.")
		}
		if exitFrame.Error != "" && exitFrame.Reason != "slow_client" {
			_, _ = fmt.Fprintf(stderr, "Shell snapshot warning: %s\n", sanitizeForTerminal(exitFrame.Error))
		} else if exitFrame.SnapshotID != "" {
			_, _ = fmt.Fprintf(stderr, "Shell closed (snapshot %s).\n", sanitizeForTerminal(exitFrame.SnapshotID))
		} else {
			_, _ = fmt.Fprintln(stderr, "Shell closed (snapshot queued in background).")
		}
		if exitFrame.Reason == "pty_exit" && exitFrame.ExitCode != 0 {
			return &exitError{code: exitFrame.ExitCode, silent: true}
		}
	}
	return nil
}
