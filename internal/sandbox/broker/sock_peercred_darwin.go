//go:build darwin

package broker

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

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
		xu      *unix.Xucred
		sockErr error
	)
	if err := rc.Control(func(fd uintptr) {
		xu, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return fmt.Errorf("peer cred control: %w", err)
	}
	if sockErr != nil || xu == nil {
		return fmt.Errorf("read LOCAL_PEERCRED: %w", sockErr)
	}
	wantUID := uint32(os.Getuid())
	if xu.Uid != wantUID {
		return fmt.Errorf("peer UID %d does not match broker UID %d", xu.Uid, wantUID)
	}
	return nil
}
