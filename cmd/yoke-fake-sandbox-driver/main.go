// Command yoke-fake-sandbox-driver is a thin executable entrypoint for the
// vendor-neutral fake sandbox driver speaking yoke.sandbox.driver/v1 over stdio.
package main

import (
	"fmt"
	"os"

	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func main() {
	if err := fakedriver.RunCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "yoke-fake-sandbox-driver: %v\n", err)
		os.Exit(1)
	}
}
