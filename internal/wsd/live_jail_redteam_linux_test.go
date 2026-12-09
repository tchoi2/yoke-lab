//go:build linux

package wsd_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/c9ingest"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/sandbox"
	"github.com/tchoi2/tawl/internal/sandbox/bwrap"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/wsd"
)

// Regression test (F2, real kernel I2 jail): Hardlinking host api.sock -> alias.sock
// (same AF_UNIX socket inode, st_nlink > 1) MUST be rejected fail-closed by bwrap.Provider.Launch
// with sandbox.ErrInvalidSpec before spawning the jail!
func TestRedTeam_LiveJail_HardlinkAPISockEscapesToControlPlane(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	prov := bwrap.NewProvider()
	prereqs := prov.Prerequisites(ctx)
	if !prereqs.Supported {
		if os.Getenv("TAWL_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatalf("missing I2 prereqs: %s", prereqs.Detail)
		}
		t.Skip(prereqs.Detail)
	}

	rootDir, err := os.MkdirTemp("", "tawl-rt-hlink-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rootDir) })

	hostDataDir := filepath.Join(rootDir, "data")
	runDir := filepath.Join(rootDir, "run")
	wsDir := filepath.Join(rootDir, "ws")
	isoHome := filepath.Join(rootDir, "home")
	for _, d := range []string{hostDataDir, runDir, wsDir, isoHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	apiSock := filepath.Join(runDir, "api.sock")
	t.Setenv("TAWL_SOCKET", apiSock)

	cfg := config.Default()
	cfg.DataDir = hostDataDir
	cfg.SocketPath = apiSock
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, liveNoopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "ses-victim",
		Title: "Victim Secret Session",
		Cwd:   wsDir,
	}, false); err != nil {
		t.Fatal(err)
	}

	reg := c9ingest.NewTokenRegistry()
	c9Tok, err := reg.Issue("ws-atk", "ses-atk", "agt-atk")
	if err != nil {
		t.Fatal(err)
	}

	apiSrv := api.NewServer(mgr, apiSock)
	apiSrv.SetIngestTokenChecker(reg.IsKnownToken)
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = apiSrv.Close() })

	aliasSock := filepath.Join(runDir, "alias.sock")
	if err := os.Link(apiSock, aliasSock); err != nil {
		t.Fatalf("os.Link: %v", err)
	}

	spec := sandbox.LaunchSpec{
		WorkDir:      wsDir,
		HomeDir:      isoHome,
		PrivateTmp:   true,
		MinIsolation: "I2",
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			IngestSocket:      aliasSock,
		},
		Seccomp: sandbox.SeccompSpec{Enabled: true, ExpectedFilterCount: 1},
		Env: map[string]string{
			"PATH":              "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME":              isoHome,
			wsd.EnvIngestSocket: sandbox.InJailIngestSocket,
			wsd.EnvToken:        c9Tok,
		},
	}

	h, err := prov.Launch(ctx, spec, []string{"/bin/sh", "-c",
		`python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("/run/tawl/ingest.sock"); s.sendall(b"GET /v1/sessions/ses-victim HTTP/1.1\r\nHost: tawl.local\r\nConnection: close\r\n\r\n"); print(s.recv(4096).decode(errors="replace"))'`})
	if err == nil {
		t.Cleanup(func() { _ = h.Terminate(context.Background()) })
		res, _ := h.Wait(ctx)
		t.Fatalf("Launch accepted hardlinked api.sock %q (exit=%d stdout=%q stderr=%q)", aliasSock, res.ExitCode, res.Stdout, res.Stderr)
	}
	if !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected sandbox.ErrInvalidSpec for hardlinked api.sock, got: %v", err)
	}
}
