//go:build linux

package web

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

const deadPeerMintReq = "POST /v1/web/login-nonce HTTP/1.1\r\nHost: yoke.sock\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

// Helper P1: connect to api.sock, optionally pass fd to grandchild P2 and exit immediately so
// SO_PEERCRED refers to a dead PID by the time the HTTP request arrives.
func TestR3DeadPeerHelper1(t *testing.T) {
	sock := os.Getenv("YOKE_R3_SOCK")
	if sock == "" {
		t.Skip()
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("YOKE_R3_MODE") == "direct" {
		_, _ = fmt.Fprint(conn, deadPeerMintReq)
		b, _ := io.ReadAll(conn)
		_ = os.WriteFile(os.Getenv("YOKE_R3_OUT"), b, 0o600)
		return
	}
	f, err := conn.(*net.UnixConn).File()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestR3DeadPeerHelper2$")
	cmd.Env = append(os.Environ(), "YOKE_R3_SOCK=", "YOKE_R3_HELPER2=1")
	cmd.ExtraFiles = []*os.File{f}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	os.Exit(0)
}

func TestR3DeadPeerHelper2(t *testing.T) {
	if os.Getenv("YOKE_R3_HELPER2") == "" {
		t.Skip()
	}
	time.Sleep(350 * time.Millisecond)
	c := os.NewFile(3, "conn")
	defer c.Close()
	_, _ = fmt.Fprint(c, deadPeerMintReq)
	b, _ := io.ReadAll(bufio.NewReader(c))
	_ = os.WriteFile(os.Getenv("YOKE_R3_OUT"), b, 0o600)
}

// R3-B1 regression: an agent descendant that connects to api.sock, hands off the fd to a
// grandchild, and exits MUST fail closed (403) and NEVER mint a human Web UI login nonce.
func TestDeadPeerFDHandoffFailsClosedOnNonceMint(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	sockDir, err := os.MkdirTemp("", "yoke-r3-dead-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	if _, err := NewServer(cfg, mgr, apiSrv); err != nil {
		t.Fatal(err)
	}
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = apiSrv.Close() })

	// Register this test process as a live agent bash process so children descend from an agent.
	agentproc.RegisterPID(os.Getpid(), "ses-r3-agent")
	t.Cleanup(func() { agentproc.UnregisterPID(os.Getpid()) })

	runMode := func(mode string) string {
		out := filepath.Join(t.TempDir(), "resp.txt")
		cmd := exec.Command(os.Args[0], "-test.run=^TestR3DeadPeerHelper1$")
		cmd.Env = append(os.Environ(), "YOKE_R3_SOCK="+cfg.SocketPath, "YOKE_R3_MODE="+mode, "YOKE_R3_OUT="+out)
		if err := cmd.Run(); err != nil {
			t.Fatalf("helper(%s): %v", mode, err)
		}
		for i := 0; i < 60; i++ {
			if b, err := os.ReadFile(out); err == nil && len(b) > 0 {
				return string(b)
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for helper(%s) output", mode)
		return ""
	}

	// Control: live agent descendant gets 403.
	ctl := runMode("direct")
	if !strings.Contains(ctl, " 403 ") {
		t.Fatalf("control (live agent descendant) expected 403, got:\n%s", ctl)
	}

	// Attack: dead-peer fd handoff MUST ALSO fail closed with 403 and mint NO nonce!
	got := runMode("handoff")
	if !strings.Contains(got, " 403 ") || strings.Contains(got, `"nonce"`) {
		t.Fatalf("R3-B1 regression: dead-peer fd handoff was not refused with 403:\n%s", got)
	}
}
