package main

import (
	"os"

	"github.com/tchoi2/tawl/internal/wsd"
)

func main() {
	os.Exit(wsd.RunCLI(os.Args[1:]))
}
