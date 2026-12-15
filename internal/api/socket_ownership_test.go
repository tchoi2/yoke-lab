package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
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

func TestSocketOwnership_ConcurrentStartSameExplicitSocket(t *testing.T) {
	for _, withStale := range []bool{false, true} {
		name := "fresh"
		if withStale {
			name = "over_stale_socket"
		}
		t.Run(name, func(t *testing.T) {
			sockDir := newTempSockDir(t)
			sock := filepath.Join(sockDir, "shared.sock")
			if withStale {
				staleLn, err := net.Listen("unix", sock)
				if err != nil {
					t.Fatalf("listen stale socket: %v", err)
				}
				if ul, ok := staleLn.(*net.UnixListener); ok {
					ul.SetUnlinkOnClose(false)
				}
				_ = staleLn.Close()
			}

			const workers = 12
			servers := make([]*Server, workers)
			for i := 0; i < workers; i++ {
				dataDir := filepath.Join(t.TempDir(), fmt.Sprintf("data-%d", i))
				cfg := config.Default()
				cfg.DataDir = dataDir
				cfg.SocketPath = sock
				cfg.Normalize()
				ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ds.Close() })
				mgr, err := sessionmanager.New(cfg, ds, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { mgr.Close() })
				servers[i] = NewServer(mgr, sock)
			}

			startGate := make(chan struct{})
			errs := make([]error, workers)
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					<-startGate
					errs[idx] = servers[idx].StartUnixSocket()
				}(i)
			}
			close(startGate)
			wg.Wait()

			winner := -1
			for i, err := range errs {
				if err == nil {
					if winner != -1 {
						t.Fatalf("multiple servers succeeded on same explicit socket: %d and %d", winner, i)
					}
					winner = i
				} else if !errors.Is(err, ErrSocketInUse) {
					t.Fatalf("loser %d returned unexpected error %v, want ErrSocketInUse", i, err)
				}
			}
			if winner == -1 {
				t.Fatalf("expected exactly one server to succeed, all %d failed: %v", workers, errs)
			}

			// Close all losers first and verify winner's socket stays live and serves /v1/status.
			for i, srv := range servers {
				if i != winner {
					_ = srv.Close()
				}
			}
			cli := NewClient(sock)
			if _, err := cli.Status(context.Background()); err != nil {
				_ = servers[winner].Close()
				t.Fatalf("winning socket failed /v1/status after losers exited: %v", err)
			}

			if err := servers[winner].Close(); err != nil {
				t.Fatalf("winner Close: %v", err)
			}
			if _, err := os.Lstat(sock); !os.IsNotExist(err) {
				t.Fatalf("expected winner socket %s to be removed on Close, stat err=%v", sock, err)
			}
			if _, err := os.Lstat(sock + ".lock"); !os.IsNotExist(err) {
				t.Fatalf("expected winner lock %s.lock to be removed on Close, stat err=%v", sock, err)
			}
		})
	}
}

func TestSocketOwnership_BindFailureDoesNotStartExportLifecycleOrLeakLock(t *testing.T) {
	sockDir := newTempSockDir(t)
	sock := filepath.Join(sockDir, "shared.sock")

	// Server A occupies the explicit socket path with DataDir A.
	srvA := NewServer(nil, sock)
	if err := srvA.StartUnixSocket(); err != nil {
		t.Fatalf("srvA StartUnixSocket: %v", err)
	}
	defer func() { _ = srvA.Close() }()

	// Server B has its own DataDir B with a planted .tmp dir.
	dataDirB := t.TempDir()
	cfgB := config.Default()
	cfgB.DataDir = dataDirB
	cfgB.SocketPath = sock
	cfgB.Normalize()
	plantedTmp := filepath.Join(dataDirB, "exports-staging", ".tmp", "keep-until-live")
	if err := os.MkdirAll(plantedTmp, 0o700); err != nil {
		t.Fatal(err)
	}

	dsB, err := store.OpenDaemonStore(cfgB.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer dsB.Close()
	mgrB, err := sessionmanager.New(cfgB, dsB, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgrB.Close()

	srvB := NewServer(mgrB, sock)
	// NewServer must be lazy: no DataDir flock acquired and no lifecycle started yet.
	if srvB.dataDirLock != nil || srvB.exportStaging != nil || srvB.exportLifecycleDone {
		t.Fatalf("NewServer eagerly acquired lock or started export lifecycle")
	}

	// StartUnixSocket MUST fail with ErrSocketInUse without starting export lifecycle or leaking DataDir lock.
	if err := srvB.StartUnixSocket(); !errors.Is(err, ErrSocketInUse) {
		t.Fatalf("srvB StartUnixSocket err=%v, want ErrSocketInUse", err)
	}
	if srvB.exportStaging != nil || srvB.exportLifecycleDone {
		t.Fatalf("failed StartUnixSocket leaked export staging sweeper goroutine")
	}
	if _, err := os.Stat(plantedTmp); err != nil {
		t.Fatalf("failed StartUnixSocket swept .tmp dir before listen succeeded: %v", err)
	}
	// DataDir B's flock MUST have been released on StartUnixSocket failure.
	lockCheck, err := AcquireDataDirLock(dataDirB)
	if err != nil {
		t.Fatalf("DataDir B lock leaked after failed StartUnixSocket: %v", err)
	}
	_ = lockCheck.Close()
}

func TestSocketOwnership_ParentDirPermissionsPolicy(t *testing.T) {
	t.Run("newly_created_dir_is_0700_and_socket_0600", func(t *testing.T) {
		base := newTempSockDir(t)
		existingAncestor := filepath.Join(base, "existing-0755")
		if err := os.MkdirAll(existingAncestor, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(existingAncestor, 0o755); err != nil {
			t.Fatal(err)
		}
		newSub := filepath.Join(existingAncestor, "new-private", "nested")
		sock := filepath.Join(newSub, "api.sock")

		srv := NewServer(nil, sock)
		if err := srv.StartUnixSocket(); err != nil {
			t.Fatalf("StartUnixSocket: %v", err)
		}
		defer func() { _ = srv.Close() }()

		// Pre-existing ancestor MUST remain 0755; newly created subdirs MUST be 0700.
		ancFI, err := os.Lstat(existingAncestor)
		if err != nil {
			t.Fatal(err)
		}
		if ancFI.Mode().Perm() != 0o755 {
			t.Fatalf("pre-existing ancestor mode = %04o, want 0755 (must not be chmodded)", ancFI.Mode().Perm())
		}
		for _, created := range []string{filepath.Join(existingAncestor, "new-private"), newSub} {
			fi, err := os.Lstat(created)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o700 {
				t.Fatalf("newly created dir %s mode = %04o, want 0700", created, fi.Mode().Perm())
			}
		}
		sockFI, err := os.Lstat(sock)
		if err != nil {
			t.Fatal(err)
		}
		if sockFI.Mode().Perm() != 0o600 {
			t.Fatalf("socket file mode = %04o, want 0600", sockFI.Mode().Perm())
		}
	})

	t.Run("preexisting_0755_dir_preserved_untouched", func(t *testing.T) {
		base := newTempSockDir(t)
		parent := filepath.Join(base, "existing-dir")
		if err := os.MkdirAll(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(parent, "api.sock")

		srv := NewServer(nil, sock)
		if err := srv.StartUnixSocket(); err != nil {
			t.Fatalf("StartUnixSocket in 0755 dir: %v", err)
		}
		defer func() { _ = srv.Close() }()

		dirFI, err := os.Lstat(parent)
		if err != nil {
			t.Fatal(err)
		}
		if dirFI.Mode().Perm() != 0o755 {
			t.Fatalf("pre-existing dir mode = %04o, want 0755 (must not silently chmod)", dirFI.Mode().Perm())
		}
		sockFI, err := os.Lstat(sock)
		if err != nil {
			t.Fatal(err)
		}
		if sockFI.Mode().Perm() != 0o600 {
			t.Fatalf("socket file mode = %04o, want 0600", sockFI.Mode().Perm())
		}
	})

	for _, badMode := range []os.FileMode{0o770, 0o775, 0o777} {
		t.Run(fmt.Sprintf("preexisting_%04o_dir_refused", badMode), func(t *testing.T) {
			base := newTempSockDir(t)
			parent := filepath.Join(base, fmt.Sprintf("writable-%04o", badMode))
			if err := os.MkdirAll(parent, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(parent, badMode); err != nil {
				t.Fatal(err)
			}
			sock := filepath.Join(parent, "api.sock")

			srv := NewServer(nil, sock)
			err := srv.StartUnixSocket()
			if err == nil {
				_ = srv.Close()
				t.Fatalf("expected StartUnixSocket to refuse %04o parent dir", badMode)
			}
			if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
				t.Fatalf("socket should not exist after refusal, statErr=%v", statErr)
			}
			if _, statErr := os.Lstat(sock + ".lock"); !os.IsNotExist(statErr) {
				t.Fatalf("lock file should not exist after refusal, statErr=%v", statErr)
			}
			// Parent directory permissions MUST remain untouched even on refusal.
			dirFI, statErr := os.Lstat(parent)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if dirFI.Mode().Perm() != badMode {
				t.Fatalf("refused dir mode changed to %04o, want %04o", dirFI.Mode().Perm(), badMode)
			}
		})
	}
}
