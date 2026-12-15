//go:build linux

package bwrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

const bridgeReadyTimeout = 5 * time.Second

// startJailBridge spawns `<selfExe> __jail-bridge ...` inside the jail from
// the caller's locked TGID thread (after RLIMIT_FSIZE, NoNewPrivs, and Landlock
// have already been applied, and while pinned to 1 CPU). It waits up to 5s for
// `'B'` on the ready-pipe fd (fd 3) so all configured listeners are bound and
// accepting before target execve proceeds.
func startJailBridge(cfg ExecConfig) (*os.Process, error) {
	hasOutbound := strings.TrimSpace(cfg.BrokerSocket) != ""
	hasInbound := strings.TrimSpace(cfg.InboundSocket) != ""
	if !hasOutbound && !hasInbound {
		return nil, nil
	}

	selfExe := InJailExecPath
	if len(os.Args) > 0 && strings.HasPrefix(os.Args[0], "/") {
		selfExe = os.Args[0]
	}

	args := []string{JailBridgeSubcommand, "-ready-fd", "3"}
	if hasOutbound {
		port := cfg.BrokerPort
		if port <= 0 {
			port = broker.DefaultBridgePort
		}
		args = append(args, "-broker-sock", cfg.BrokerSocket, "-broker-port", strconv.Itoa(port))
	}
	if hasInbound {
		if cfg.InboundTargetPort <= 0 || cfg.InboundTargetPort > 65535 {
			return nil, fmt.Errorf("invalid inbound target port %d", cfg.InboundTargetPort)
		}
		args = append(args, "-inbound-sock", cfg.InboundSocket, "-inbound-port", strconv.Itoa(cfg.InboundTargetPort))
	}

	devNull, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/null: %w", err)
	}
	defer func() { _ = devNull.Close() }()

	readyR, readyW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create bridge ready pipe: %w", err)
	}
	defer func() { _ = readyR.Close() }()

	cmd := exec.Command(selfExe, args...)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig: syscall.SIGKILL,
	}

	if err := cmd.Start(); err != nil {
		_ = readyW.Close()
		return nil, fmt.Errorf("start %s: %w", JailBridgeSubcommand, err)
	}
	_ = readyW.Close()

	_ = readyR.SetReadDeadline(time.Now().Add(bridgeReadyTimeout))
	buf := make([]byte, 512)
	n, rerr := readyR.Read(buf)
	if rerr != nil || n < 1 || buf[0] != 'B' {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if n > 1 && buf[0] == 'E' {
			return nil, fmt.Errorf("%s failed: %s", JailBridgeSubcommand, strings.TrimSpace(string(buf[1:n])))
		}
		if rerr != nil {
			return nil, fmt.Errorf("wait %s ready: %w", JailBridgeSubcommand, rerr)
		}
		return nil, fmt.Errorf("wait %s ready: unexpected handshake byte %q", JailBridgeSubcommand, buf[:n])
	}

	return cmd.Process, nil
}

func writeBridgeReadyError(readyFD int, msg string) {
	if readyFD < 0 {
		return
	}
	payload := "E" + strings.TrimSpace(msg)
	if len(payload) > 512 {
		payload = payload[:512]
	}
	_, _ = syscall.Write(readyFD, []byte(payload))
	_ = syscall.Close(readyFD)
}

func runJailBridge(args []string) int {
	fs := flag.NewFlagSet(JailBridgeSubcommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	readyFD := fs.Int("ready-fd", -1, "inherited pipe fd for ready handshake")
	brokerSock := fs.String("broker-sock", "", "in-jail path to host egress broker UDS")
	brokerPort := fs.Int("broker-port", 0, "in-jail loopback port for egress TCP->UDS relay")
	inboundSock := fs.String("inbound-sock", "", "in-jail UDS path for inbound UDS->TCP relay")
	inboundPort := fs.Int("inbound-port", 0, "in-jail loopback target port for inbound relay")

	if err := fs.Parse(args); err != nil {
		writeBridgeReadyError(*readyFD, "parse flags: "+err.Error())
		return 2
	}
	if *readyFD >= 0 {
		syscall.CloseOnExec(*readyFD)
	}

	hasOutbound := strings.TrimSpace(*brokerSock) != "" && *brokerPort > 0
	hasInbound := strings.TrimSpace(*inboundSock) != "" && *inboundPort > 0
	if !hasOutbound && !hasInbound {
		writeBridgeReadyError(*readyFD, "no outbound or inbound bridge configured")
		return 2
	}

	var (
		tcpLn  net.Listener
		unixLn net.Listener
		err    error
	)

	if hasOutbound {
		tcpLn, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *brokerPort))
		if err != nil {
			writeBridgeReadyError(*readyFD, fmt.Sprintf("listen outbound 127.0.0.1:%d: %v", *brokerPort, err))
			return 1
		}
	}

	if hasInbound {
		inPath := strings.TrimSpace(*inboundSock)
		if fi, lerr := os.Lstat(inPath); lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
				if tcpLn != nil {
					_ = tcpLn.Close()
				}
				writeBridgeReadyError(*readyFD, fmt.Sprintf("refusing non-socket inbound path %s", inPath))
				return 1
			}
			_ = os.Remove(inPath)
		}
		syscall.Umask(0o077)
		unixLn, err = listenInboundUnixPrivate(inPath)
		if err != nil {
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			writeBridgeReadyError(*readyFD, fmt.Sprintf("listen inbound %s: %v", inPath, err))
			return 1
		}
		if err := os.Chmod(inPath, 0o600); err != nil {
			_ = unixLn.Close()
			_ = os.Remove(inPath)
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			writeBridgeReadyError(*readyFD, fmt.Sprintf("chmod inbound %s: %v", inPath, err))
			return 1
		}
	}

	// All configured listeners are bound and accepting; signal ready to __jail-exec.
	if *readyFD >= 0 {
		if err := writeByteEINTR(*readyFD, 'B'); err != nil {
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			if unixLn != nil {
				_ = unixLn.Close()
			}
			return 1
		}
		_ = syscall.Close(*readyFD)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	var wg sync.WaitGroup
	if tcpLn != nil {
		outSock := strings.TrimSpace(*brokerSock)
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveAcceptLoop(tcpLn, func(c net.Conn) {
				up, derr := net.DialTimeout("unix", outSock, 5*time.Second)
				if derr != nil {
					_ = c.Close()
					return
				}
				relayBidirectional(c, up)
			})
		}()
	}

	if unixLn != nil {
		targetAddr := fmt.Sprintf("127.0.0.1:%d", *inboundPort)
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveAcceptLoop(unixLn, func(c net.Conn) {
				if err := verifyInboundPeerUID(c); err != nil {
					_ = c.Close()
					return
				}
				up, derr := net.DialTimeout("tcp4", targetAddr, 2*time.Second)
				if derr != nil {
					_ = c.Close()
					return
				}
				relayBidirectional(c, up)
			})
		}()
	}

	<-sigCh
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if unixLn != nil {
		_ = unixLn.Close()
		_ = os.Remove(strings.TrimSpace(*inboundSock))
	}
	wg.Wait()
	return 0
}

func listenInboundUnixPrivate(inPath string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var fchmodErr error
			if err := c.Control(func(fd uintptr) {
				if ferr := unix.Fchmod(int(fd), 0o600); ferr != nil {
					fchmodErr = fmt.Errorf("fchmod 0600 inbound unix socket: %w", ferr)
				}
			}); err != nil {
				return err
			}
			return fchmodErr
		},
	}
	return lc.Listen(context.Background(), "unix", inPath)
}

func verifyInboundPeerUID(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok || uc == nil {
		return fmt.Errorf("unexpected non-unix inbound connection %T", c)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var (
		ucred   *syscall.Ucred
		sockErr error
	)
	if err := rc.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if sockErr != nil || ucred == nil {
		return fmt.Errorf("read SO_PEERCRED: %w", sockErr)
	}
	if ucred.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("inbound peer UID %d != %d", ucred.Uid, os.Getuid())
	}
	return nil
}

func serveAcceptLoop(ln net.Listener, handle func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		go handle(c)
	}
}

type halfCloser interface {
	CloseWrite() error
}

func relayBidirectional(a, b net.Conn) {
	defer func() {
		_ = a.Close()
		_ = b.Close()
	}()

	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if hc, ok := dst.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-done
	<-done
}
