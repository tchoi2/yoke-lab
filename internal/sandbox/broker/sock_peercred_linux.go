//go:build linux

package broker

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// verifyUnixPeerSameUID enforces Linux kernel SO_PEERCRED UID matching against
// the current process UID so another local user on a shared host can never talk
// to the host egress broker even if filesystem permissions are relaxed.
func verifyUnixPeerSameUID(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok || uc == nil {
		return fmt.Errorf("unexpected non-unix peer connection %T", c)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("peer syscall conn: %w", err)
	}
	var (
		ucred   *syscall.Ucred
		sockErr error
	)
	if err := rc.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("peer cred control: %w", err)
	}
	if sockErr != nil || ucred == nil {
		return fmt.Errorf("read SO_PEERCRED: %w", sockErr)
	}
	wantUID := uint32(os.Getuid())
	if ucred.Uid != wantUID {
		return fmt.Errorf("peer UID %d does not match broker UID %d", ucred.Uid, wantUID)
	}
	return nil
}
