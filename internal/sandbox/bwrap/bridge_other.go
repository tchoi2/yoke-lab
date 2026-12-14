//go:build !linux

package bwrap

import (
	"fmt"
	"os"
	"runtime"
)

func runJailBridge(_ []string) int {
	fmt.Fprintf(os.Stderr, "yoke %s: unsupported on %s/%s (requires Linux)\n", JailBridgeSubcommand, runtime.GOOS, runtime.GOARCH)
	return 126
}
