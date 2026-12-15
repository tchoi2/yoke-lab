//go:build darwin

package wsd

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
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
		xu      *unix.Xucred
		sockErr error
	)
	if err := rc.Control(func(fd uintptr) {
		xu, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return err
	}
	if sockErr != nil || xu == nil {
		return fmt.Errorf("read LOCAL_PEERCRED: %w", sockErr)
	}
	wantUID := uint32(os.Getuid())
	if xu.Uid != wantUID {
		return fmt.Errorf("hook peer UID %d does not match wsd UID %d", xu.Uid, wantUID)
	}
	return nil
}
