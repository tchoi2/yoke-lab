//go:build linux

package bwrap

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// Regression test (F2): Hardlinking api.sock to another filename (same AF_UNIX socket inode,
// st_nlink > 1 and os.SameFile match) MUST fail closed with sandbox.ErrInvalidSpec.
func TestRedTeam_Bwrap_IngestSocketHardlinkToAPISockBypass(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	sockDir := filepath.Join(dir, "run")
	for _, d := range []string{ws, sockDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	apiSock := filepath.Join(sockDir, "api.sock")
	ln, err := net.Listen("unix", apiSock)
	if err != nil {
		t.Fatalf("listen api.sock: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	t.Setenv("YOKE_SOCKET", apiSock)

	hardlinkSock := filepath.Join(sockDir, "alias.sock")
	if err := os.Link(apiSock, hardlinkSock); err != nil {
		t.Fatalf("hardlink api.sock: %v", err)
	}

	opts := BuildOptions{
		ExecPath:     "/usr/local/bin/yoke",
		BwrapVersion: BwrapVersion{0, 9, 0},
		TargetArch:   "amd64",
	}
	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			IngestSocket:      hardlinkSock,
		},
		Env: map[string]string{
			"PATH": "/usr/bin:/bin",
			"HOME": "/tmp",
		},
	}

	plan, err := BuildPlan(spec, []string{"/bin/true"}, opts)
	if !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("BuildPlan accepted hardlink %q to live control-plane api.sock %q (err=%v, args=%v)",
			hardlinkSock, apiSock, err, plan.BwrapArgs)
	}
}

// Regression test (F5): Symlinked parent directories on IngestSocket MUST be rejected
// fail-closed (both when colliding with BrokerSocket and when pointing to ingest.sock).
func TestRedTeam_Bwrap_IngestSocketSymlinkParentBypassesBrokerCollisionAndSymlinkGuard(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	sockDir := filepath.Join(dir, "run")
	for _, d := range []string{ws, sockDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	brokerSock := filepath.Join(sockDir, "broker.sock")
	bln, err := net.Listen("unix", brokerSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bln.Close() })

	ingestSock := filepath.Join(sockDir, "ingest.sock")
	iln, err := net.Listen("unix", ingestSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = iln.Close() })

	symParent := filepath.Join(dir, "symrun")
	if err := os.Symlink(sockDir, symParent); err != nil {
		t.Fatal(err)
	}

	opts := BuildOptions{
		ExecPath:     "/usr/local/bin/yoke",
		BwrapVersion: BwrapVersion{0, 9, 0},
		TargetArch:   "amd64",
	}

	// Case A: IngestSocket resolves to broker.sock via symlinked parent dir.
	specA := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			BrokerSocket:      brokerSock,
			IngestSocket:      filepath.Join(symParent, "broker.sock"),
		},
		Env: map[string]string{"PATH": "/usr/bin:/bin", "HOME": "/tmp"},
	}
	if _, err := BuildPlan(specA, []string{"/bin/true"}, opts); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("IngestSocket via symlink parent %q collided with BrokerSocket %q and was accepted (err=%v)",
			specA.Network.IngestSocket, brokerSock, err)
	}

	// Case B: Symlinked ancestor directory on ingest.sock.
	specB := specA
	specB.Network.BrokerSocket = ""
	specB.Network.IngestSocket = filepath.Join(symParent, "ingest.sock")
	if _, err := BuildPlan(specB, []string{"/bin/true"}, opts); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("IngestSocket traversing symlink parent %q was accepted (err=%v)",
			specB.Network.IngestSocket, err)
	}
}

// Regression test (F10): D8.9 env hygiene MUST forbid YOKE_INGEST_SOCKET (and case variants)
// from being passed into jailed processes.
func TestRedTeam_Bwrap_ForbiddenEnvMissesYokeIngestSocket(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	opts := BuildOptions{
		ExecPath:     "/usr/local/bin/yoke",
		BwrapVersion: BwrapVersion{0, 9, 0},
		TargetArch:   "amd64",
	}
	for _, envKey := range []string{"YOKE_INGEST_SOCKET", "yoke_ingest_socket", "yoke_socket"} {
		spec := sandbox.LaunchSpec{
			WorkDir:    ws,
			PrivateTmp: true,
			Env: map[string]string{
				"PATH": "/usr/bin:/bin",
				"HOME": "/tmp",
				envKey: "/host/secret/run/ingest.sock",
			},
		}
		if _, err := BuildPlan(spec, []string{"/bin/true"}, opts); !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Fatalf("BuildPlan allowed forbidden host control-plane env %q into jail (err=%v)", envKey, err)
		}
	}
}

// Regression test (F3, real kernel I2 jail): Because /run/yoke/ingest.sock is bind-mounted
// read-only (--ro-bind), a compromised jailed process attempting `chmod 0000 /run/yoke/ingest.sock`
// fails with EROFS, leaving the shared host ingest.sock inode mode (0600) and sibling dialability intact.
func TestRedTeam_Bwrap_JailedProcessCanChmodHostIngestSocketTo0000DoS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	prov := NewProvider()
	prereqs := prov.Prerequisites(ctx)
	if !prereqs.Supported {
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatalf("missing I2 prereqs: %s", prereqs.Detail)
		}
		t.Skip(prereqs.Detail)
	}

	rootDir, err := os.MkdirTemp("", "yoke-rt-chmod-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(rootDir, "run", "ingest.sock"), 0o600)
		_ = os.RemoveAll(rootDir)
	})

	ws := filepath.Join(rootDir, "ws")
	isoHome := filepath.Join(rootDir, "home")
	runDir := filepath.Join(rootDir, "run")
	for _, d := range []string{ws, isoHome, runDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ingestSock := filepath.Join(runDir, "ingest.sock")
	ln, err := net.Listen("unix", ingestSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.Chmod(ingestSock, 0o600); err != nil {
		t.Fatal(err)
	}

	spec := sandbox.LaunchSpec{
		WorkDir:      ws,
		HomeDir:      isoHome,
		PrivateTmp:   true,
		MinIsolation: "I2",
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			IngestSocket:      ingestSock,
		},
		Seccomp: sandbox.SeccompSpec{Enabled: true, ExpectedFilterCount: 1},
		Env: map[string]string{
			"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME": isoHome,
		},
	}

	h, err := prov.Launch(ctx, spec, []string{"/bin/sh", "-c", "chmod 0000 /run/yoke/ingest.sock"})
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	res, err := h.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}

	fi, statErr := os.Lstat(ingestSock)
	if statErr != nil {
		t.Fatalf("Lstat host ingest.sock: %v", statErr)
	}
	dialConn, dialErr := net.DialTimeout("unix", ingestSock, time.Second)
	if dialConn != nil {
		_ = dialConn.Close()
	}

	if fi.Mode().Perm() != 0o600 || dialErr != nil {
		t.Fatalf("jailed process sabotaged host ingest.sock! exit=%d stderr=%q host_mode=%#o sibling_dial_err=%v",
			res.ExitCode, res.Stderr, fi.Mode().Perm(), dialErr)
	}
}
