package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tchoi2/tawl/internal/testutil/fakeopencode"
)

func resolveStateDir() string {
	if v := os.Getenv("FAKE_OPENCODE_STATE_DIR"); v != "" {
		return v
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "opencode-fake")
	}
	if home := os.Getenv("HOME"); home != "" {
		return filepath.Join(home, ".local", "share", "opencode-fake")
	}
	return filepath.Join(os.TempDir(), "fake-opencode-state")
}

func envOrNil(key string) any {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return nil
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	hostname := fs.String("hostname", "127.0.0.1", "bind hostname")
	port := fs.Int("port", 0, "bind port")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "fake-opencode serve: %v\n", err)
		return 2
	}

	stateDir := resolveStateDir()
	_ = fakeopencode.RecordInvocation(stateDir, map[string]any{
		"mode":            "serve",
		"pid":             os.Getpid(),
		"hostname":        *hostname,
		"port":            *port,
		"home":            envOrNil("HOME"),
		"xdg_data_home":   envOrNil("XDG_DATA_HOME"),
		"xdg_config_home": envOrNil("XDG_CONFIG_HOME"),
		"xdg_state_home":  envOrNil("XDG_STATE_HOME"),
		"tmux":            envOrNil("TMUX"),
		"tmux_pane":       envOrNil("TMUX_PANE"),
		"claudecode":      envOrNil("CLAUDECODE"),
		"args":            os.Args[1:],
	})

	srv, err := fakeopencode.NewServer(fakeopencode.Options{StateDir: stateDir})
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-opencode init: %v\n", err)
		return 1
	}
	defer srv.Close()

	addr := net.JoinHostPort(*hostname, strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-opencode listen %s: %v\n", addr, err)
		return 1
	}

	httpSrv := &http.Server{Handler: srv.Handler()}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		if serr := httpSrv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			errCh <- serr
		}
		close(errCh)
	}()

	select {
	case <-sigCh:
		_ = fakeopencode.ShutdownHTTP(httpSrv, 2*time.Second)
		return 0
	case serr := <-errCh:
		if serr != nil {
			fmt.Fprintf(os.Stderr, "fake-opencode serve error: %v\n", serr)
			return 1
		}
		return 0
	}
}

func runInteractive(args []string) int {
	fs := flag.NewFlagSet("opencode", flag.ContinueOnError)
	serverURL := fs.String("server", "", "opencode server URL")
	sessionID := fs.String("session", "", "opencode session ID")
	sessionShort := fs.String("s", "", "opencode session ID (short)")
	prompt := fs.String("prompt", "", "optional initial prompt")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "fake-opencode: %v\n", err)
		return 2
	}
	sid := *sessionID
	if sid == "" {
		sid = *sessionShort
	}

	stateDir := resolveStateDir()
	_ = fakeopencode.RecordInvocation(stateDir, map[string]any{
		"mode":            "pty",
		"pid":             os.Getpid(),
		"server_url":      *serverURL,
		"session_id":      sid,
		"home":            envOrNil("HOME"),
		"xdg_data_home":   envOrNil("XDG_DATA_HOME"),
		"xdg_config_home": envOrNil("XDG_CONFIG_HOME"),
		"xdg_state_home":  envOrNil("XDG_STATE_HOME"),
		"args":            os.Args[1:],
	})

	healthy := false
	if *serverURL != "" {
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get(strings.TrimRight(*serverURL, "/") + "/global/health")
		if err == nil {
			healthy = resp.StatusCode >= 200 && resp.StatusCode < 300
			_ = resp.Body.Close()
		}
	}

	fmt.Printf("FAKE_OPENCODE_PTY server=%s session=%s healthy=%v\n", *serverURL, sid, healthy)
	if *prompt != "" {
		fmt.Printf("PTY_PROMPT: %s\n", *prompt)
	}

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "/exit" || line == "exit" {
			fmt.Println("PTY_EXIT")
			return 0
		}
		fmt.Printf("PTY_ECHO: %s\n", line)
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		os.Exit(runServe(os.Args[2:]))
	}
	os.Exit(runInteractive(os.Args[1:]))
}
