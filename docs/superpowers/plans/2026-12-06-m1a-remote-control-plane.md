# M1a: Remote control plane and unified session feed (tawl) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make tawl drivable from a second machine over Tailscale, safely, and emit one session feed that lists tawl sessions and live Claude Code sessions together, for tmux session-jump.

**Architecture:** The TCP web server already mounts `/v1/` behind `hostAndAuthGuard`. We (1) remove the implicit "any private/CGNAT IP is trusted" rule so every non-loopback request needs the bearer token unless `trusted_cidrs` is set explicitly, (2) let `api.Client` talk to a base URL with a bearer token, (3) add a global `--server` / `TAWL_SERVER` to the CLI, (4) add read-only Claude Code discovery from `~/.claude/sessions/<pid>.json`, exposed at `GET /v1/external-sessions`, and (5) add `tawl sessions list --format jump [--all-hosts]`.

**Tech Stack:** Go 1.27 stdlib only (net/http, encoding/json, os, sync). No new dependencies.

**Scope:** M1 of the control-plane roadmap. M1 is split: this plan is **M1a**. **M1b** (Workspace / RepoBinding / Environment / ExternalRef tables and the trajectory schema) gets its own plan after M1a merges.

## Global Constraints

- No new direct Go dependencies (proposal: control plane stays under 10 direct deps; today there are 4).
- Every non-loopback HTTP path requires the token (Bearer header, `tawl_auth` cookie, or `?token=`) unless the client IP is inside an **explicitly configured** `trusted_cidrs` entry. Loopback stays trusted.
- Claude Code discovery is **read-only**: read only `~/.claude/sessions/*.json`. Never open `*.key` files or anything else under `~/.claude`. Never write there.
- Remote mode must never auto-start a local daemon (`install.EnsureDaemonRunning` is skipped when `--server` is set).
- Keep the existing unix-socket path working unchanged for local use.
- Tests must not touch a real tmux server, the real `~/.claude`, or the user's running `tawl serve` (use `t.TempDir()`, `httptest`, and an injected home dir).
- Run `go test ./...` and `go vet ./...` green before each commit. Commit after each task with a conventional message ending in the `Co-Authored-By` trailer for your model. Do not push; the human pushes.

## File Structure

- Modify `internal/web/web.go` — `isTrustedIP`: drop implicit private/CGNAT trust; add startup warning helper.
- Modify `internal/web/web_test.go` — add auth matrix test.
- Modify `cmd/tawl/main.go` — warn on non-loopback listen without token; global `--server`; jump format; `--all-hosts`.
- Modify `internal/api/api.go` — `Client` gets `base` + `token`; new `NewRemoteClient`; route + client method for external sessions.
- Create `internal/api/client_test.go` — remote client against `httptest`.
- Create `internal/discovery/claudecode.go` + `claudecode_test.go` — Claude Code session discovery.
- Create `internal/jumpfeed/jumpfeed.go` + `jumpfeed_test.go` — feed line formatting and multi-host merge.
- Modify `internal/config/config.go` — `RemoteServers []RemoteServer` (`[[remote_servers]]` in TOML) and `TAWL_SERVER` handling.

---

### Task 1: Token on every non-loopback path

**Files:**
- Modify: `internal/web/web.go` (`isTrustedIP`, around lines 128-149)
- Modify: `cmd/tawl/main.go` (`cmdServe`, after `webSrv` is started, ~line 511)
- Test: `internal/web/web_test.go`

**Interfaces:**
- Produces: `func (s *Server) isTrustedIP(remoteAddr string) bool` — true only for loopback or an explicit CIDR match. `func ListenWarning(cfg config.Config) string` — non-empty when listening beyond loopback with no token.

- [ ] **Step 1: Write the failing test** (append to `internal/web/web_test.go`)

```go
func TestAuthRequiredForNonLoopback(t *testing.T) {
	cfg := config.Default()
	cfg.AuthToken = "s3cret"
	s := &Server{cfg: cfg}

	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:5555", true},
		{"[::1]:5555", true},
		{"10.1.2.3:5555", false},   // private LAN: no longer implicitly trusted
		{"100.101.1.2:5555", false}, // Tailscale CGNAT: no longer implicitly trusted
		{"8.8.8.8:5555", false},
	}
	for _, c := range cases {
		if got := s.isTrustedIP(c.addr); got != c.want {
			t.Errorf("isTrustedIP(%s)=%v want %v", c.addr, got, c.want)
		}
	}

	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	s.cidrs = []*net.IPNet{n}
	if !s.isTrustedIP("100.101.1.2:5555") {
		t.Errorf("explicit trusted_cidrs must still be honoured")
	}
}

func TestListenWarning(t *testing.T) {
	cfg := config.Default()
	cfg.ListenAddr = "0.0.0.0:7070"
	cfg.AuthToken = ""
	if ListenWarning(cfg) == "" {
		t.Fatal("expected warning for 0.0.0.0 without token")
	}
	cfg.AuthToken = "x"
	if ListenWarning(cfg) != "" {
		t.Fatal("no warning expected when token set")
	}
	cfg.AuthToken = ""
	cfg.ListenAddr = "127.0.0.1:7070"
	if ListenWarning(cfg) != "" {
		t.Fatal("no warning expected for loopback listen")
	}
}
```

Add `"net"` to the test imports.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/web/ -run 'TestAuthRequiredForNonLoopback|TestListenWarning' -v`
Expected: FAIL — `10.1.2.3` and `100.101.1.2` return true; `ListenWarning` undefined.

- [ ] **Step 3: Write minimal implementation** in `internal/web/web.go`

Replace the body of `isTrustedIP` with:

```go
func (s *Server) isTrustedIP(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	// Only explicitly configured CIDRs are trusted without a token.
	// (Previously any RFC1918/CGNAT address was trusted when trusted_cidrs was empty.)
	for _, n := range s.cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ListenWarning returns a human warning when the server listens beyond loopback
// without an auth token (every non-loopback request will then get 403).
func ListenWarning(cfg config.Config) string {
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	if host == "localhost" || cfg.AuthToken != "" || len(cfg.TrustedCIDRs) > 0 {
		return ""
	}
	return fmt.Sprintf("WARNING: listening on %s with no auth_token: remote clients will be refused. Set TAWL_AUTH_TOKEN (or auth_token in config) to allow remote access.", cfg.ListenAddr)
}
```

Keep `isCGNAT` (still used by the Host-header guard).

In `cmd/tawl/main.go` `cmdServe`, right after the web server starts successfully, add:

```go
	if w := web.ListenWarning(cfg); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
```

- [ ] **Step 4: Run tests**

Run: `go test ./internal/web/ -v && go vet ./...`
Expected: PASS (the existing `TestAPISocketAndWebSecurityGuards` uses `httptest` on 127.0.0.1, so it still passes).

- [ ] **Step 5: Commit**

```bash
git add internal/web/web.go internal/web/web_test.go cmd/tawl/main.go
git commit -m "fix(web): require token for all non-loopback clients unless trusted_cidrs is explicit"
```

---

### Task 2: Remote API client (base URL + bearer token)

**Files:**
- Modify: `internal/api/api.go` (`Client`, `NewClient`, `doJSON`, `StreamEventsReady`, ~lines 485-690)
- Create: `internal/api/client_test.go`

**Interfaces:**
- Produces:
  - `func NewRemoteClient(baseURL, token string) *Client` — `baseURL` like `https://devbox.tail1234.ts.net:7070` (trailing slash trimmed).
  - `func (c *Client) Target() string` — `"unix:"+sockPath` or the base URL; used in error messages and the jump feed.
  - `NewClient(sockPath)` keeps its signature and behaviour.

- [ ] **Step 1: Write the failing test** (`internal/api/client_test.go`)

```go
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tchoi2/tawl/internal/store"
)

func TestRemoteClientSendsBearerAndUsesBaseURL(t *testing.T) {
	var gotAuth, gotPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{{ID: "abc", Title: "t"}})
	}))
	defer ts.Close()

	cli := NewRemoteClient(ts.URL+"/", "tok123")
	rows, err := cli.ListSessions(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok123" {
		t.Fatalf("Authorization=%q", gotAuth)
	}
	if gotPath != "/v1/sessions" {
		t.Fatalf("path=%q", gotPath)
	}
	if len(rows) != 1 || rows[0].ID != "abc" {
		t.Fatalf("rows=%+v", rows)
	}
	if cli.Target() != ts.URL {
		t.Fatalf("Target=%q", cli.Target())
	}
}

func TestRemoteClientSSEUsesBaseURL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sessions/s1/events" || r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "bad", 400)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"type\":\"x\"}\n\n"))
	}))
	defer ts.Close()

	n := 0
	err := NewRemoteClient(ts.URL, "k").StreamEvents(context.Background(), "s1", func(ev engine.Event) { n++ })
	if err != nil || n != 1 {
		t.Fatalf("err=%v n=%d", err, n)
	}
}
```

Add `"github.com/tchoi2/tawl/internal/engine"` to the imports (`engine.Event` has `Type EventType \`json:"type"\``, so the payload above unmarshals).

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/api/ -run TestRemoteClient -v`
Expected: FAIL — `NewRemoteClient` undefined.

- [ ] **Step 3: Implement** in `internal/api/api.go`

```go
type Client struct {
	sockPath string
	base     string // "http://tawl.sock" for unix, else remote base URL
	token    string
	http     *http.Client
}

func NewClient(sockPath string) *Client {
	return &Client{
		sockPath: sockPath,
		base:     "http://tawl.sock",
		http: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sockPath)
				},
			},
		},
	}
}

func NewRemoteClient(baseURL, token string) *Client {
	return &Client{
		base:  strings.TrimRight(baseURL, "/"),
		token: token,
		http:  &http.Client{},
	}
}

func (c *Client) Target() string {
	if c.sockPath != "" {
		return "unix:" + c.sockPath
	}
	return c.base
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return req, nil
}
```

In `doJSON`, replace `http.NewRequestWithContext(ctx, method, "http://tawl.sock"+path, body)` with `c.newRequest(ctx, method, path, body)` and change the connect error to:

```go
		return fmt.Errorf("connect to %s: %w (is `tawl serve` running?)", c.Target(), err)
```

In `StreamEventsReady`, replace the request construction with:

```go
	req, err := c.newRequest(ctx, http.MethodGet, fmt.Sprintf("/v1/sessions/%s/events", url.PathEscape(sessionID)), nil)
```

Grep the file for any other `"http://tawl.sock"` literal and route it through `newRequest` the same way.

- [ ] **Step 4: Run tests**

Run: `go test ./internal/api/ ./internal/web/ ./internal/tui/ -v 2>&1 | tail -30 && go vet ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/api/api.go internal/api/client_test.go
git commit -m "feat(api): remote client over base URL with bearer token"
```

---

### Task 3: CLI `--server` / `TAWL_SERVER` and remote config

**Files:**
- Modify: `internal/config/config.go` (Config struct, `Load` env section)
- Modify: `cmd/tawl/main.go` (`run`, `cmdSessions`)
- Test: `internal/config/config_test.go`, `cmd/tawl/main_test.go` (create if absent)

**Interfaces:**
- Consumes: `api.NewRemoteClient`, `api.NewClient`.
- Produces:
  - `type RemoteServer struct { Name string \`toml:"name"\`; URL string \`toml:"url"\`; TokenEnv string \`toml:"token_env"\` }` and `Config.RemoteServers []RemoteServer \`toml:"remote_servers"\``.
  - `Config.Server string` (not in TOML; from `TAWL_SERVER` or `--server`).
  - `func (r RemoteServer) Token() string` — `os.Getenv(r.TokenEnv)`, falling back to `TAWL_AUTH_TOKEN`.
  - `func newClient(ctx context.Context, cfg config.Config) (*api.Client, error)` in `cmd/tawl/main.go` — remote when `cfg.Server != ""` (token from `TAWL_AUTH_TOKEN`), else ensures local daemon then unix client.
  - `func extractGlobalFlags(args []string) (server string, rest []string)` — strips `--server X` / `--server=X` from anywhere before the subcommand args.

- [ ] **Step 1: Write the failing tests**

`internal/config/config_test.go`:

```go
func TestRemoteServersAndTawlServerEnv(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`
[[remote_servers]]
name = "devbox"
url = "https://devbox.example.ts.net:7070"
token_env = "DEVBOX_TAWL_TOKEN"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TAWL_SERVER", "https://other:7070")
	t.Setenv("DEVBOX_TAWL_TOKEN", "abc")
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "https://other:7070" {
		t.Fatalf("Server=%q", cfg.Server)
	}
	if len(cfg.RemoteServers) != 1 || cfg.RemoteServers[0].Token() != "abc" {
		t.Fatalf("RemoteServers=%+v", cfg.RemoteServers)
	}
}
```

(Check the existing imports and the `Load(path)` signature in `config_test.go`; add `os`/`path/filepath` if missing.)

`cmd/tawl/main_test.go`:

```go
package main

import (
	"reflect"
	"testing"
)

func TestExtractGlobalFlags(t *testing.T) {
	cases := []struct {
		in       []string
		server   string
		rest     []string
	}{
		{[]string{"--server", "https://h:7070", "sessions", "ls"}, "https://h:7070", []string{"sessions", "ls"}},
		{[]string{"--server=https://h:7070", "sessions"}, "https://h:7070", []string{"sessions"}},
		{[]string{"sessions", "ls"}, "", []string{"sessions", "ls"}},
	}
	for _, c := range cases {
		s, r := extractGlobalFlags(c.in)
		if s != c.server || !reflect.DeepEqual(r, c.rest) {
			t.Errorf("extractGlobalFlags(%v)=%q,%v", c.in, s, r)
		}
	}
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/config/ ./cmd/tawl/ -run 'TestRemoteServers|TestExtractGlobalFlags' -v`
Expected: FAIL — undefined fields/functions.

- [ ] **Step 3: Implement**

`internal/config/config.go`: add to `Config` under "Paths & Transport":

```go
	// Remote control plane
	Server        string         `toml:"-"`
	RemoteServers []RemoteServer `toml:"remote_servers"`
```

Add the type:

```go
type RemoteServer struct {
	Name     string `toml:"name"`
	URL      string `toml:"url"`
	TokenEnv string `toml:"token_env"`
}

func (r RemoteServer) Token() string {
	if r.TokenEnv != "" {
		if v := os.Getenv(r.TokenEnv); v != "" {
			return v
		}
	}
	return os.Getenv("TAWL_AUTH_TOKEN")
}
```

In `Load`, next to the other `TAWL_*` env reads:

```go
	if v := os.Getenv("TAWL_SERVER"); v != "" {
		cfg.Server = v
	}
```

`cmd/tawl/main.go`:

```go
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

func newClient(ctx context.Context, cfg config.Config) (*api.Client, error) {
	if cfg.Server != "" {
		return api.NewRemoteClient(cfg.Server, cfg.AuthToken), nil
	}
	if _, err := install.EnsureDaemonRunning(ctx, cfg); err != nil {
		return nil, err
	}
	return api.NewClient(cfg.SocketPath), nil
}
```

At the top of `run(args)`: `server, args := extractGlobalFlags(args)` and, if `server != ""`, `os.Setenv("TAWL_SERVER", server)` so every subcommand's `config.Load("")` picks it up. In `cmdSessions`, replace the `EnsureDaemonRunning` + `api.NewClient` lines with:

```go
	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}
```

Do the same in any other subcommand that builds `api.NewClient(cfg.SocketPath)` after `EnsureDaemonRunning` (grep for both). Leave `serve`, `acp`, `install`, `uninstall`, `setup` untouched — they are local-only; if `--server` is passed to them, return `errors.New("--server is not supported for <cmd>")`.

Add `--server URL` and `TAWL_SERVER` to the usage/help text.

- [ ] **Step 4: Run tests**

Run: `go test ./... 2>&1 | tail -20 && go vet ./...`
Expected: PASS.

- [ ] **Step 5: Manual end-to-end check (isolated, no real daemon touched)**

```bash
go build -o /tmp/tawl-m1a ./cmd/tawl
export T=$(mktemp -d)
TAWL_HOME=$T/home TAWL_SOCKET=$T/api.sock TAWL_AUTH_TOKEN=devtok \
  /tmp/tawl-m1a serve --listen 127.0.0.1:47171 --socket $T/api.sock & SP=$!
sleep 2
# create via socket, list via remote
TAWL_HOME=$T/home TAWL_SOCKET=$T/api.sock /tmp/tawl-m1a sessions create --id m1a --title m1a --cwd $T
TAWL_AUTH_TOKEN=devtok /tmp/tawl-m1a --server http://127.0.0.1:47171 sessions ls
TAWL_AUTH_TOKEN=wrong  /tmp/tawl-m1a --server http://127.0.0.1:47171 sessions ls   # loopback is trusted, so still works; that is expected
kill $SP; rm -rf $T
```

Expected: the remote `sessions ls` prints the `m1a` row. (Token rejection for non-loopback is covered by Task 1's unit test; to see it live, the human runs the same command from a second Tailscale machine.)

- [ ] **Step 6: Commit**

```bash
git add internal/config/ cmd/tawl/
git commit -m "feat(cli): --server/TAWL_SERVER remote mode and [[remote_servers]] config"
```

---

### Task 4: Read-only Claude Code session discovery

**Files:**
- Create: `internal/discovery/claudecode.go`
- Create: `internal/discovery/claudecode_test.go`
- Modify: `internal/api/api.go` (route `GET /v1/external-sessions`, client method)

**Interfaces:**
- Produces:

```go
type ExternalSession struct {
	Harness   string    `json:"harness"`    // "claude-code"
	ID        string    `json:"id"`         // sessionId
	PID       int       `json:"pid"`
	Name      string    `json:"name"`
	Cwd       string    `json:"cwd"`
	Status    string    `json:"status"`     // e.g. "idle", "busy" (as reported)
	Kind      string    `json:"kind"`       // e.g. "interactive"
	TmuxTarget string   `json:"tmux_target"` // e.g. "⑂ repo name:@939.%1189" or ""
	UpdatedAt time.Time `json:"updated_at"`
}

// DiscoverClaudeCode lists live Claude Code sessions from <home>/.claude/sessions/*.json.
// alive reports whether a pid is running; pass nil for the /proc-based default.
func DiscoverClaudeCode(home string, alive func(pid int) bool) ([]ExternalSession, error)
```

- `func (c *Client) ListExternalSessions(ctx context.Context) ([]discovery.ExternalSession, error)` → `GET /v1/external-sessions`.

The on-disk file shape (observed on Claude Code 2.1.332; treat every field as optional):

```json
{"pid":1017939,"sessionId":"4b3332a6-...","cwd":"/home/user/src/myrepo","startedAt":1796415441491,
 "kind":"interactive","entrypoint":"cli","tmux":"⑂ myrepo feature-x:@939.%1189",
 "name":"claude-feature-x-a3","status":"idle","updatedAt":1796450686961}
```

`updatedAt` / `startedAt` are Unix **milliseconds**.

- [ ] **Step 1: Write the failing test** (`internal/discovery/claudecode_test.go`)

```go
package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverClaudeCode(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".claude", "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("100.json", `{"pid":100,"sessionId":"s-live","cwd":"/w/a","kind":"interactive","tmux":"⑂ repo a:@1.%2","name":"live-one","status":"idle","updatedAt":1796450686961}`)
	write("200.json", `{"pid":200,"sessionId":"s-dead","cwd":"/w/b","status":"busy","updatedAt":1796450686961}`)
	write("300.json", `not json`)
	write("100.abcdef.key", `SECRET-MUST-NOT-BE-READ`)

	alive := func(pid int) bool { return pid == 100 }
	got, err := DiscoverClaudeCode(home, alive)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 live session, got %d: %+v", len(got), got)
	}
	s := got[0]
	if s.Harness != "claude-code" || s.ID != "s-live" || s.PID != 100 || s.Name != "live-one" ||
		s.TmuxTarget != "⑂ repo a:@1.%2" || s.Status != "idle" || s.UpdatedAt.UnixMilli() != 1796450686961 {
		t.Fatalf("bad mapping: %+v", s)
	}
}

func TestDiscoverClaudeCodeMissingDir(t *testing.T) {
	got, err := DiscoverClaudeCode(t.TempDir(), func(int) bool { return true })
	if err != nil || len(got) != 0 {
		t.Fatalf("missing dir should be empty, nil: %v %v", got, err)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/discovery/ -v`
Expected: FAIL — package/function undefined.

- [ ] **Step 3: Implement** (`internal/discovery/claudecode.go`)

```go
// Package discovery finds sessions run by other harnesses, read-only.
package discovery

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

type ExternalSession struct {
	Harness    string    `json:"harness"`
	ID         string    `json:"id"`
	PID        int       `json:"pid"`
	Name       string    `json:"name"`
	Cwd        string    `json:"cwd"`
	Status     string    `json:"status"`
	Kind       string    `json:"kind"`
	TmuxTarget string    `json:"tmux_target"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type ccSessionFile struct {
	PID       int    `json:"pid"`
	SessionID string `json:"sessionId"`
	Cwd       string `json:"cwd"`
	Kind      string `json:"kind"`
	Tmux      string `json:"tmux"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	UpdatedAt int64  `json:"updatedAt"`
}

func procAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

func DiscoverClaudeCode(home string, alive func(pid int) bool) ([]ExternalSession, error) {
	if alive == nil {
		alive = procAlive
	}
	// Only *.json; the sibling *.key files hold secrets and must never be opened.
	matches, err := filepath.Glob(filepath.Join(home, ".claude", "sessions", "*.json"))
	if err != nil {
		return nil, err
	}
	out := []ExternalSession{}
	for _, p := range matches {
		b, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // raced with session exit
			}
			continue
		}
		var f ccSessionFile
		if json.Unmarshal(b, &f) != nil || f.SessionID == "" || !alive(f.PID) {
			continue
		}
		out = append(out, ExternalSession{
			Harness:    "claude-code",
			ID:         f.SessionID,
			PID:        f.PID,
			Name:       f.Name,
			Cwd:        f.Cwd,
			Status:     f.Status,
			Kind:       f.Kind,
			TmuxTarget: f.Tmux,
			UpdatedAt:  time.UnixMilli(f.UpdatedAt).UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out, nil
}
```

Route in `internal/api/api.go` (register next to `GET /v1/sessions`):

```go
	mux.HandleFunc("GET /v1/external-sessions", s.handleListExternalSessions)
```

```go
func (s *Server) handleListExternalSessions(w http.ResponseWriter, r *http.Request) {
	home, err := os.UserHomeDir()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	rows, err := discovery.DiscoverClaudeCode(home, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rows)
}
```

(`writeJSON` is at `internal/api/api.go:96`; add `"os"` and the discovery import.)

Client:

```go
func (c *Client) ListExternalSessions(ctx context.Context) ([]discovery.ExternalSession, error) {
	var out []discovery.ExternalSession
	err := c.doJSON(ctx, http.MethodGet, "/v1/external-sessions", nil, &out)
	return out, err
}
```

Add an `api` package test that sets `HOME` to a temp dir via `t.Setenv("HOME", ...)`, writes one session file with `"pid": os.Getpid()` (alive), serves `s.Handler()` through `httptest`, and asserts `ListExternalSessions` via `NewRemoteClient(ts.URL, "")` returns it. Look at how `internal/web/web_test.go` constructs `sessionmanager.New` + `api.NewServer` and reuse that setup.

- [ ] **Step 4: Run tests**

Run: `go test ./internal/discovery/ ./internal/api/ -v && go vet ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/discovery/ internal/api/
git commit -m "feat(discovery): read-only Claude Code session discovery at GET /v1/external-sessions"
```

---

### Task 5: `tawl sessions list --format jump [--all-hosts]`

**Files:**
- Create: `internal/jumpfeed/jumpfeed.go`, `internal/jumpfeed/jumpfeed_test.go`
- Modify: `cmd/tawl/main.go` (`cmdSessions` list branch)

**Interfaces:**
- Consumes: `store.SessionIndexRow`, `discovery.ExternalSession`, `api.Client.ListSessions`, `api.Client.ListExternalSessions`, `config.RemoteServer`.
- Produces:

```go
// Line is one feed entry. Rendered as 5 tab-separated fields:
//   badge \t label \t target \t status \t host
// target forms:  "tmux:%<pane>" | "tmux:@<window>" | "tmux:<session>" (switch-client -t)
//                "tawl:<host>:<session id>"  (tawl --server <url> sessions attach <id>)
//                "cc:<host>:<session id>"    (external session without tmux target)
type Line struct {
	Badge, Label, Target, Status, Host string
	UpdatedAt time.Time
}
func (l Line) String() string
func FromTawl(host string, rows []store.SessionIndexRow) []Line
func FromExternal(host string, rows []discovery.ExternalSession) []Line
type Source struct { Host string; Client *api.Client }
// Collect queries every source concurrently (per-source timeout), merges, sorts by UpdatedAt desc.
// Errors are returned per host, never fatal.
func Collect(ctx context.Context, sources []Source, timeout time.Duration) ([]Line, map[string]error)
```

Badges: tawl sessions `◆`, Claude Code `✳`. Label: tawl → `Title` (plus ` [branch]` if `WorktreeBranch`), Claude Code → `Name` or base of `Cwd`. Tabs and newlines inside fields are replaced with spaces. Claude Code `TmuxTarget` `"⑂ repo a:@1.%2"` → target `tmux:%2` (pane ID `.%<n>` when present; else `tmux:@<window>` when `:@<n>` is present; else `tmux:<session>` prefix); empty TmuxTarget → target `cc:<host>:<id>`.

- [ ] **Step 1: Write the failing test** (`internal/jumpfeed/jumpfeed_test.go`)

```go
package jumpfeed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/discovery"
	"github.com/tchoi2/tawl/internal/store"
)

func TestLineFormatting(t *testing.T) {
	tl := FromTawl("devbox", []store.SessionIndexRow{{ID: "s1", Title: "fix\tbug", WorktreeBranch: "feat/x", ActiveStatus: "running", UpdatedAt: "2026-12-06T10:00:00Z"}})
	if got := tl[0].String(); got != "◆\tfix bug [feat/x]\ttawl:devbox:s1\trunning\tdevbox" {
		t.Fatalf("tawl line %q", got)
	}
	cl := FromExternal("devbox", []discovery.ExternalSession{
		{Harness: "claude-code", ID: "c1", Name: "cc-one", Status: "idle", TmuxTarget: "⑂ repo a:@1.%2"},
		{Harness: "claude-code", ID: "c2", Cwd: "/w/proj", Status: "busy"},
	})
	if got := cl[0].String(); got != "✳\tcc-one\ttmux:%2\tidle\tdevbox" {
		t.Fatalf("cc line %q", got)
	}
	if got := cl[1].String(); got != "✳\tproj\tcc:devbox:c2\tbusy\tdevbox" {
		t.Fatalf("cc no-tmux line %q", got)
	}
}

func TestCollectMergesAndReportsErrors(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions":
			_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{{ID: "s1", Title: "a", UpdatedAt: "2026-12-06T10:00:00Z"}})
		case "/v1/external-sessions":
			_ = json.NewEncoder(w).Encode([]discovery.ExternalSession{{Harness: "claude-code", ID: "c1", Name: "b", UpdatedAt: time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)}})
		}
	}))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 401) }))
	defer bad.Close()

	lines, errs := Collect(context.Background(), []Source{
		{Host: "devbox", Client: api.NewRemoteClient(ok.URL, "")},
		{Host: "laptop", Client: api.NewRemoteClient(bad.URL, "")},
	}, 2*time.Second)
	if len(lines) != 2 || !strings.HasPrefix(lines[0].String(), "✳\tb") {
		t.Fatalf("want cc (newer) first, got %+v", lines)
	}
	if errs["laptop"] == nil || errs["devbox"] != nil {
		t.Fatalf("errs=%v", errs)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/jumpfeed/ -v`
Expected: FAIL — package undefined.

- [ ] **Step 3: Implement** (`internal/jumpfeed/jumpfeed.go`)

```go
// Package jumpfeed renders tawl + external sessions as tab-separated lines for tmux session-jump.
package jumpfeed

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/discovery"
	"github.com/tchoi2/tawl/internal/store"
)

const (
	BadgeTawl       = "◆"
	BadgeClaudeCode = "✳"
)

type Line struct {
	Badge, Label, Target, Status, Host string
	UpdatedAt                          time.Time
}

var clean = strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")

func (l Line) String() string {
	return strings.Join([]string{clean.Replace(l.Badge), clean.Replace(l.Label), clean.Replace(l.Target), clean.Replace(l.Status), clean.Replace(l.Host)}, "\t")
}

func FromTawl(host string, rows []store.SessionIndexRow) []Line {
	out := make([]Line, 0, len(rows))
	for _, r := range rows {
		label := r.Title
		if label == "" {
			label = r.ID
		}
		if r.WorktreeBranch != "" {
			label += " [" + r.WorktreeBranch + "]"
		}
		ts, _ := time.Parse(time.RFC3339Nano, r.UpdatedAt)
		out = append(out, Line{Badge: BadgeTawl, Label: label, Target: "tawl:" + host + ":" + r.ID, Status: r.ActiveStatus, Host: host, UpdatedAt: ts})
	}
	return out
}

func FromExternal(host string, rows []discovery.ExternalSession) []Line {
	out := make([]Line, 0, len(rows))
	for _, e := range rows {
		label := e.Name
		if label == "" {
			label = filepath.Base(e.Cwd)
		}
		target := "cc:" + host + ":" + e.ID
		if e.TmuxTarget != "" {
			sess := e.TmuxTarget
			if i := strings.LastIndex(sess, ":@"); i >= 0 {
				sess = sess[:i]
			}
			target = "tmux:" + sess
		}
		out = append(out, Line{Badge: BadgeClaudeCode, Label: label, Target: target, Status: e.Status, Host: host, UpdatedAt: e.UpdatedAt})
	}
	return out
}

type Source struct {
	Host   string
	Client *api.Client
}

func Collect(ctx context.Context, sources []Source, timeout time.Duration) ([]Line, map[string]error) {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		lines []Line
		errs  = map[string]error{}
	)
	for _, src := range sources {
		wg.Add(1)
		go func(src Source) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			rows, err := src.Client.ListSessions(cctx, false)
			if err != nil {
				mu.Lock()
				errs[src.Host] = err
				mu.Unlock()
				return
			}
			got := FromTawl(src.Host, rows)
			if ext, err := src.Client.ListExternalSessions(cctx); err == nil {
				got = append(got, FromExternal(src.Host, ext)...)
			} else {
				mu.Lock()
				errs[src.Host] = err
				mu.Unlock()
			}
			mu.Lock()
			lines = append(lines, got...)
			mu.Unlock()
		}(src)
	}
	wg.Wait()
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].UpdatedAt.After(lines[j].UpdatedAt) })
	return lines, errs
}
```

Note: in `TestCollectMergesAndReportsErrors`, the "laptop" server 401s on `/v1/sessions`, so its error is set; "devbox" succeeds on both, so `errs["devbox"]` stays nil. `store.SessionIndexRow.UpdatedAt` is an RFC3339 string (`internal/store/types.go:114`).

CLI (`cmd/tawl/main.go`, list branch of `cmdSessions`): add flags

```go
		format := fs.String("format", "table", "Output format: table|json|jump")
		allHosts := fs.Bool("all-hosts", false, "With --format jump: also query every [[remote_servers]] entry")
```

Keep `--json` as an alias for `--format json`. For `--format jump`:

```go
		if *format == "jump" {
			host, _ := os.Hostname()
			srcs := []jumpfeed.Source{{Host: host, Client: cli}}
			if *allHosts {
				for _, rs := range cfg.RemoteServers {
					srcs = append(srcs, jumpfeed.Source{Host: rs.Name, Client: api.NewRemoteClient(rs.URL, rs.Token())})
				}
			}
			lines, errs := jumpfeed.Collect(ctx, srcs, 3*time.Second)
			for _, l := range lines {
				fmt.Println(l.String())
			}
			for h, e := range errs {
				fmt.Fprintf(os.Stderr, "tawl: %s: %v\n", h, e)
			}
			return nil
		}
```

When `cfg.Server` is set, use the server URL's hostname as `host` instead of `os.Hostname()`.

- [ ] **Step 4: Run tests and a live smoke check**

Run: `go test ./... 2>&1 | tail -20 && go vet ./...`
Expected: PASS.

Then, against a throwaway daemon as in Task 3 Step 5, run `/tmp/tawl-m1a sessions ls --format jump`. Expected: one `◆` line for the test session plus `✳` lines for the user's live Claude Code sessions (it reads the real `~/.claude/sessions/*.json` read-only; that is intended).

- [ ] **Step 5: Commit**

```bash
git add internal/jumpfeed/ cmd/tawl/main.go
git commit -m "feat(cli): sessions ls --format jump [--all-hosts] unified feed of tawl + Claude Code sessions"
```

---

## Out of scope for this plan (follow-ups)

- **session-jump / tmux-window-palette consumption** lives in `~/.dotfiles/config/tmux/plugins-local/session-jump/` (a different repo). Once this merges, a dotfiles change appends `tawl sessions ls --format jump --all-hosts` lines to the picker and dispatches on the target prefix: `tmux:` → `switch-client -t`; `tawl:<host>:<id>` → `display-popup -E "tawl --server <url> sessions attach <id>"`. The orchestrating Claude Code session does that.
- **Thin inline attach client**: `tawl sessions attach` (`tui.RunAttachREPL`) already runs over `*api.Client`, so after Task 2 it works remotely. A slimmer attach UI is M2.
- **mTLS**: the bearer token over Tailscale (WireGuard-encrypted) is the M1 mechanism. For HTTPS, use `tailscale serve` in front of `127.0.0.1:7070`, or add TLS flags in M1b.
- **M1b**: Workspace / RepoBinding / Environment / ExternalRef tables, trajectory schema.

## Final verification

- [ ] `go test ./... && go vet ./...` green.
- [ ] `git log --oneline origin/main..HEAD` shows 5 commits, one per task.
- [ ] Write a short report to `/tmp/m1a-agy-report.md`: what changed, test output summary, deviations from this plan and why, and anything left unresolved. Then tell the orchestrating session it's ready (see the seed prompt).
