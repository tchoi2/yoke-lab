package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/tchoi2/tawl/internal/testutil/fakemodel"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "Loopback listen address")
	model := flag.String("model", "demo", "Model ID exposed on /v1/models")
	reply := flag.String("reply", "Release notes drafted.", "Canned assistant reply")
	urlFile := flag.String("url-file", "", "Optional path to write the bound base URL")
	flag.Parse()

	srv, err := fakemodel.Start(*listen, *model, *reply)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-model: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()

	if *urlFile != "" {
		tmp := *urlFile + ".tmp"
		if err := os.WriteFile(tmp, []byte(srv.URL()+"\n"), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "fake-model: write url file: %v\n", err)
			os.Exit(1)
		}
		if err := os.Rename(tmp, *urlFile); err != nil {
			fmt.Fprintf(os.Stderr, "fake-model: rename url file: %v\n", err)
			os.Exit(1)
		}
	}
	fmt.Println(srv.URL())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}
