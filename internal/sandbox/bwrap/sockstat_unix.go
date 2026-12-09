//go:build unix

package bwrap

import (
	"fmt"
	"os"
	"syscall"
)

// checkSingleLinkSocket enforces that a bound Zone 1 ingest socket has exactly one
// directory link (st_nlink == 1), rejecting hardlink aliases to control-plane sockets.
func checkSingleLinkSocket(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fmt.Errorf("unable to inspect socket link count")
	}
	if uint64(st.Nlink) != 1 {
		return fmt.Errorf("socket must not have hardlinks (nlink=%d)", uint64(st.Nlink))
	}
	return nil
}
