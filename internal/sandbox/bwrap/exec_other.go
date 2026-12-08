//go:build !linux

package bwrap

import (
	"fmt"
	"os"
	"runtime"
)

func runJailExec(_ []string) int {
	fmt.Fprintf(os.Stderr, "tawl %s: unsupported on %s/%s (requires Linux)\n", JailExecSubcommand, runtime.GOOS, runtime.GOARCH)
	return 126
}
