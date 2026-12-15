package api

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func newTempSockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "yoke-sk-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestSocketOwnership_RefusesToStealLiveSocket(t *testing.T) {
	dir := newTempSockDir(t)
	sock := filepath.Join(dir, "api.sock")

	a := NewServer(nil, sock)
	if err := a.StartUnixSocket(); err != nil {
		t.Fatalf("daemon A StartUnixSocket: %v", err)
	}
	defer func() { _ = a.Close() }()

	b := NewServer(nil, sock)
	errB := b.StartUnixSocket()
	if !errors.Is(errB, ErrSocketInUse) {
		t.Fatalf("second daemon start on live socket: err=%v, want ErrSocketInUse", errB)
	}
	// Closing the refused server MUST NOT unlink daemon A's live socket.
	if err := b.Close(); err != nil {
		t.Fatalf("daemon B Close: %v", err)
	}

	if _, statErr := os.Lstat(sock); statErr != nil {
		t.Fatalf("socket removed after refused server Close: %v", statErr)
	}
	conn, dialErr := net.Dial("unix", sock)
	if dialErr != nil {
		t.Fatalf("daemon A socket unreachable after refused server Close: %v", dialErr)
	}
	_ = conn.Close()

	if err := a.Close(); err != nil {
		t.Fatalf("daemon A Close: %v", err)
	}
	if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
		t.Fatalf("expected daemon A Close to remove its own socket, statErr=%v", statErr)
	}
}

func TestSocketOwnership_StaleSocketCleanedUpAndRebound(t *testing.T) {
	dir := newTempSockDir(t)
	sock := filepath.Join(dir, "api.sock")

	// Simulate a crashed daemon that left an orphaned socket file on disk.
	staleLn, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen stale socket: %v", err)
	}
	if ul, ok := staleLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = staleLn.Close()

	srv := NewServer(nil, sock)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket over stale socket failed: %v", err)
	}
	defer func() { _ = srv.Close() }()

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial rebound socket: %v", err)
	}
	_ = conn.Close()
}

func TestSocketOwnership_InodeCheckedUnlinkDoesNotRemoveReplacedSocket(t *testing.T) {
	dir := newTempSockDir(t)
	sock := filepath.Join(dir, "api.sock")
	otherSock := filepath.Join(dir, "replacement.sock")

	a := NewServer(nil, sock)
	if err := a.StartUnixSocket(); err != nil {
		t.Fatalf("daemon A StartUnixSocket: %v", err)
	}

	// Bind a second socket at another path and atomically rename it over sock
	// to simulate an external replacement with a different inode.
	repLn, err := net.Listen("unix", otherSock)
	if err != nil {
		_ = a.Close()
		t.Fatalf("listen replacement socket: %v", err)
	}
	if ul, ok := repLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	defer func() {
		_ = repLn.Close()
		_ = os.Remove(sock)
	}()

	if err := os.Rename(otherSock, sock); err != nil {
		_ = a.Close()
		t.Fatalf("rename replacement socket: %v", err)
	}

	// Closing A MUST NOT unlink the replacement socket because its inode differs.
	if err := a.Close(); err != nil {
		t.Fatalf("daemon A Close: %v", err)
	}
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("daemon A Close unlinked replacement socket with different inode: %v", err)
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("replacement socket unreachable after daemon A Close: %v", err)
	}
	_ = conn.Close()
}

func TestSocketOwnership_InstDirCleanedUpOnClose(t *testing.T) {
	dir := newTempSockDir(t)
	instDir := filepath.Join(dir, "inst-0123456789ab")
	sock := filepath.Join(instDir, "api.sock")

	srv := NewServer(nil, sock)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(instDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty inst-* dir %s to be removed on Close, got err=%v", instDir, err)
	}

	// If another file (e.g. ingest.sock) remains in inst-*, Close must leave the directory intact.
	srv2 := NewServer(nil, sock)
	if err := srv2.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket #2: %v", err)
	}
	sibling := filepath.Join(instDir, "ingest.sock")
	if err := os.WriteFile(sibling, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv2.Close(); err != nil {
		t.Fatalf("Close #2: %v", err)
	}
	if _, err := os.Stat(sibling); err != nil {
		t.Fatalf("expected sibling file in non-empty inst-* dir to remain intact: %v", err)
	}
}

func TestSocketOwnership_DataDirFlockPreventsConcurrentDaemonsAndSafeTmpSweep(t *testing.T) {
	dataDir := t.TempDir()
	sockDir := newTempSockDir(t)

	cfgA := config.Default()
	cfgA.DataDir = dataDir
	cfgA.SocketPath = filepath.Join(sockDir, "a.sock")
	cfgA.Normalize()

	dsA, err := store.OpenDaemonStore(cfgA.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer dsA.Close()
	mgrA, err := sessionmanager.New(cfgA, dsA, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgrA.Close()

	srvA := NewServer(mgrA, cfgA.SocketPath)
	if err := srvA.StartUnixSocket(); err != nil {
		t.Fatalf("srvA StartUnixSocket: %v", err)
	}
	defer func() { _ = srvA.Close() }()

	// Plant active in-flight temp directories owned by live daemon A.
	activeExp := filepath.Join(dataDir, "exports-staging", ".tmp", "active-export")
	activeImp := filepath.Join(dataDir, "imports", ".tmp", "active-import")
	for _, d := range []string{activeExp, activeImp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Constructing a second server on the same DataDir MUST NOT wipe A's active .tmp dirs,
	// and starting it MUST fail with ErrDataDirLocked.
	cfgB := cfgA
	cfgB.SocketPath = filepath.Join(sockDir, "b.sock")
	srvB := NewServer(mgrA, cfgB.SocketPath)
	defer func() { _ = srvB.Close() }()

	for _, d := range []string{activeExp, activeImp} {
		if _, err := os.Stat(d); err != nil {
			t.Fatalf("second server wiped live daemon's temp dir %s: %v", d, err)
		}
	}
	if err := srvB.StartUnixSocket(); !errors.Is(err, ErrDataDirLocked) {
		t.Fatalf("second server StartUnixSocket on locked DataDir: err=%v, want ErrDataDirLocked", err)
	}

	// After daemon A closes and releases the flock, daemon B can start and sweep stale .tmp dirs.
	if err := srvA.Close(); err != nil {
		t.Fatalf("srvA Close: %v", err)
	}
	if err := srvB.StartUnixSocket(); err != nil {
		t.Fatalf("srvB StartUnixSocket after srvA Close failed: %v", err)
	}
	for _, d := range []string{activeExp, activeImp} {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("expected srvB to sweep stale temp dir %s after acquiring DataDir flock, err=%v", d, err)
		}
	}
}
