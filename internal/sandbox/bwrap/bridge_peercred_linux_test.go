//go:build linux

package bwrap

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInboundUnixBridgePrivateModeAndPeerUID(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "inbound")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "serve.sock")

	ln, err := listenInboundUnixPrivate(sockPath)
	if err != nil {
		t.Fatalf("listenInboundUnixPrivate: %v", err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("lstat inbound sock: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("inbound sock mode = %04o, want 0600", fi.Mode().Perm())
	}

	errCh := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		defer func() { _ = c.Close() }()
		errCh <- verifyInboundPeerUID(c)
	}()

	client, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial inbound sock: %v", err)
	}
	defer func() { _ = client.Close() }()

	if verr := <-errCh; verr != nil {
		t.Fatalf("verifyInboundPeerUID failed for same-UID peer: %v", verr)
	}

	// Non-unix connections must fail closed.
	p1, p2 := net.Pipe()
	defer func() {
		_ = p1.Close()
		_ = p2.Close()
	}()
	if err := verifyInboundPeerUID(p1); err == nil {
		t.Fatalf("expected verifyInboundPeerUID to reject non-unix net.Conn")
	}
}
