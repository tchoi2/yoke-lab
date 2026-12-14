package main

import (
	"os"

	"github.com/tchoi2/yoke/internal/wsd"
)

func main() {
	os.Exit(wsd.RunCLI(os.Args[1:]))
}
