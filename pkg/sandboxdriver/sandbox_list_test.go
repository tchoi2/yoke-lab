package sandboxdriver_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/tchoi2/tawl/pkg/sandboxdriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver/fakedriver"
)

func startFakeDriverClient(t *testing.T, cfg fakedriver.Config) (*sandboxdriver.Client, *fakedriver.Driver) {
	t.Helper()
	drv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	srv := drv.NewServer()
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), c2sR, s2cW)
		_ = s2cW.Close()
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		<-srvDone
	})
	return cli, drv
}

func TestSandboxListCapabilityGatedAndRemoteRefDestroy(t *testing.T) {
	ctx := context.Background()

	t.Run("supported_list_and_remote_ref_destroy", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.RunID = "run-w3-test-1"
		cli, drv := startFakeDriverClient(t, cfg)

		hs, err := cli.Handshake(ctx)
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if !hs.Capabilities.SandboxList {
			t.Fatalf("expected Capabilities.SandboxList=true")
		}
		if hs.DriverRunID != "run-w3-test-1" {
			t.Fatalf("DriverRunID = %q, want run-w3-test-1", hs.DriverRunID)
		}

		cr, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		drv.SeedSandboxForTest("sb-seeded", "remote://ref-seeded-42", sandboxdriver.StateStopped, time.Now().UTC().Add(-20*time.Minute), map[string]string{
			"tawl-driver":     "true",
			"tawl-driver-run": "run-w3-test-1",
			"tawl-sandbox-id": "sb-seeded",
		})

		listed, err := cli.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
		if err != nil {
			t.Fatalf("ListSandboxes: %v", err)
		}
		if len(listed.Sandboxes) != 2 {
			t.Fatalf("ListSandboxes returned %d sandboxes, want 2: %+v", len(listed.Sandboxes), listed.Sandboxes)
		}

		// Destroy seeded sandbox strictly by RemoteRef (passing a different/empty SandboxID).
		dresp, err := cli.DestroySandboxWithRef(ctx, "", "remote://ref-seeded-42")
		if err != nil || !dresp.Destroyed {
			t.Fatalf("DestroySandboxWithRef: resp=%+v err=%v", dresp, err)
		}

		listedAfter, err := cli.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
		if err != nil {
			t.Fatalf("ListSandboxes(after): %v", err)
		}
		if len(listedAfter.Sandboxes) != 1 || listedAfter.Sandboxes[0].SandboxID != cr.SandboxID {
			t.Fatalf("expected only %s remaining, got %+v", cr.SandboxID, listedAfter.Sandboxes)
		}
	})

	t.Run("disabled_capability_returns_err_not_supported", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.DisableSandboxList = true
		cli, _ := startFakeDriverClient(t, cfg)

		hs, err := cli.Handshake(ctx)
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if hs.Capabilities.SandboxList {
			t.Fatalf("expected Capabilities.SandboxList=false")
		}
		if _, err := cli.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("client ListSandboxes when disabled: want ErrNotSupported, got %v", err)
		}
		// Bypass client check via raw Call to verify server-side gating too.
		var raw sandboxdriver.ListSandboxesResp
		if err := cli.Call(ctx, sandboxdriver.MethodSandboxList, sandboxdriver.ListSandboxesReq{}, &raw); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("server MethodSandboxList when disabled: want ErrNotSupported, got %v", err)
		}
	})
}
