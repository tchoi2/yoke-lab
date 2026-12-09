package wsd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tchoi2/tawl/internal/c9ingest"
)

// MaybeRunWSD intercepts `tawl __wsd ...` at the very start of main() or TestMain()
// so `/run/tawl/jail-exec __wsd ...` works inside bwrap jails without extra host binaries.
func MaybeRunWSD() {
	if len(os.Args) > 1 && os.Args[1] == Subcommand {
		os.Exit(RunCLI(os.Args[2:]))
	}
}

// RunCLI executes the Zone 3 wsd relay CLI (`run` or `emit`), reading ONLY Zone 3
// TAWL_WSD_* environment variables (never control-plane socket, auth token, or config).
func RunCLI(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "emit":
			return runEmitCLI(args[1:])
		case "run":
			return runDaemonCLI(args[1:])
		case "-h", "--help", "help":
			fmt.Fprintln(os.Stderr, "usage: wsd [run|emit] [flags]")
			return 0
		}
	}
	return runDaemonCLI(args)
}

func runDaemonCLI(args []string) int {
	fs := flag.NewFlagSet("wsd", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	defSock := strings.TrimSpace(os.Getenv(EnvIngestSocket))
	if defSock == "" {
		defSock = DefaultInJailIngestSocket
	}
	defKeepalive := DefaultKeepaliveInterval
	if raw := strings.TrimSpace(os.Getenv(EnvKeepalive)); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			defKeepalive = d
		}
	}

	ingestSock := fs.String("ingest-socket", defSock, "C9 ingest-only Unix socket path")
	token := fs.String("token", "", "Per-workspace C9 ingest token (prefer TAWL_WSD_TOKEN env)")
	sessionID := fs.String("session", strings.TrimSpace(os.Getenv(EnvSessionID)), "Target session ID")
	hookSock := fs.String("hook-socket", strings.TrimSpace(os.Getenv(EnvHookSocket)), "Optional local hook UDS path")
	hookFIFO := fs.String("hook-fifo", strings.TrimSpace(os.Getenv(EnvHookFIFO)), "Optional local hook FIFO path")
	outboxPath := fs.String("outbox", strings.TrimSpace(os.Getenv(EnvOutboxPath)), "Optional bounded disk outbox file path")
	keepalive := fs.Duration("keepalive", defKeepalive, "C9 keepalive interval (default 60s)")
	flushInterval := fs.Duration("flush-interval", DefaultFlushInterval, "Outbox flush interval")
	readyFile := fs.String("ready-file", "", "Optional file path written once listeners are ready")
	readStdin := fs.Bool("stdin", false, "Read NDJSON events from stdin")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	tok := strings.TrimSpace(*token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv(EnvToken))
	}

	cfg := Config{
		IngestSocket:      *ingestSock,
		Token:             tok,
		SessionID:         *sessionID,
		HookSocket:        *hookSock,
		HookFIFO:          *hookFIFO,
		OutboxPath:        *outboxPath,
		KeepaliveInterval: *keepalive,
		FlushInterval:     *flushInterval,
		ReadyFile:         *readyFile,
		Stderr:            os.Stderr,
	}
	if *readStdin {
		cfg.Stdin = os.Stdin
	}

	relay, err := NewRelay(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wsd: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := relay.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "wsd: %v\n", err)
		return 1
	}
	return 0
}

func runEmitCLI(args []string) int {
	fs := flag.NewFlagSet("wsd emit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	defSock := strings.TrimSpace(os.Getenv(EnvIngestSocket))
	if defSock == "" {
		defSock = DefaultInJailIngestSocket
	}

	ingestSock := fs.String("ingest-socket", defSock, "C9 ingest-only Unix socket path")
	hookSock := fs.String("hook-socket", strings.TrimSpace(os.Getenv(EnvHookSocket)), "Local wsd hook UDS path (preferred when wsd daemon is running)")
	token := fs.String("token", "", "Per-workspace C9 ingest token (prefer TAWL_WSD_TOKEN env)")
	sessionID := fs.String("session", strings.TrimSpace(os.Getenv(EnvSessionID)), "Target session ID")
	evType := fs.String("type", "", "Event type (e.g. hook.PreToolUse)")
	harness := fs.String("harness", "wsd", "Harness name")
	payloadRaw := fs.String("payload", "", "Optional JSON object payload")
	trustedClaim := fs.Bool("trusted", false, "Optional untrusted claim field (Zone 1 always overwrites to false)")
	fromStdin := fs.Bool("stdin", false, "Read a single JSON event from stdin")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	var ev c9ingest.WireEvent
	if *fromStdin {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, maxInputLineBytes))
		if err != nil {
			fmt.Fprintf(os.Stderr, "wsd emit: read stdin: %v\n", err)
			return 1
		}
		if err := json.Unmarshal(data, &ev); err != nil {
			fmt.Fprintf(os.Stderr, "wsd emit: invalid JSON on stdin: %v\n", err)
			return 1
		}
	} else {
		ev.Type = strings.TrimSpace(*evType)
		ev.Harness = strings.TrimSpace(*harness)
		ev.Trusted = *trustedClaim
		if p := strings.TrimSpace(*payloadRaw); p != "" {
			ev.Payload = json.RawMessage(p)
		}
	}

	if strings.TrimSpace(ev.Type) == "" {
		fmt.Fprintln(os.Stderr, "wsd emit: --type (or --stdin JSON with type) is required")
		return 2
	}

	if hs := strings.TrimSpace(*hookSock); hs != "" {
		if err := EmitToHookSocket(hs, ev); err != nil {
			fmt.Fprintf(os.Stderr, "wsd emit: hook socket: %v\n", err)
			return 1
		}
		return 0
	}

	tok := strings.TrimSpace(*token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv(EnvToken))
	}
	sid := strings.TrimSpace(*sessionID)
	if tok == "" || sid == "" {
		fmt.Fprintln(os.Stderr, "wsd emit: --hook-socket OR (--ingest-socket, --session, and TAWL_WSD_TOKEN) are required")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := EmitDirect(ctx, *ingestSock, tok, sid, ev); err != nil {
		fmt.Fprintf(os.Stderr, "wsd emit: %v\n", err)
		return 1
	}
	return 0
}
