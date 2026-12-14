//go:build darwin

package agentproc

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestReadUnixPeerCredDarwin(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "cred-darwin.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}

	type result struct {
		cred PeerCred
		ok   bool
		err  error
	}
	ch := make(chan result, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, aerr := ln.Accept()
		if aerr != nil {
			ch <- result{err: aerr}
			return
		}
		defer c.Close()
		cred, ok := ReadUnixPeerCred(c)
		ch <- result{cred: cred, ok: ok}
	}()
	defer func() {
		_ = ln.Close()
		wg.Wait()
	}()

	cli, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	res := <-ch
	if res.err != nil {
		t.Fatalf("accept failed: %v", res.err)
	}
	if !res.ok || !res.cred.Valid || res.cred.PID != os.Getpid() || int(res.cred.UID) != os.Getuid() {
		t.Fatalf("unexpected darwin peer cred: %+v ok=%v (want Valid=true pid=%d uid=%d)", res.cred, res.ok, os.Getpid(), os.Getuid())
	}
}
