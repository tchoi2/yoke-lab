//go:build linux

package wsd

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

func verifyUnixPeerSameUID(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok || uc == nil {
		return fmt.Errorf("unexpected non-unix hook connection %T", c)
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
	wantUID := uint32(os.Getuid())
	if ucred.Uid != wantUID {
		return fmt.Errorf("hook peer UID %d does not match wsd UID %d", ucred.Uid, wantUID)
	}
	return nil
}
