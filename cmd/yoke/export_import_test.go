package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestCLIExportPreviewGateWritesNothingBeforeConfirm(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "s", "api.sock")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	mgr, err := sessionmanager.New(cfg, ds, cliNoopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.Close() })

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "preview-sess",
		Title: "Preview Gate Test",
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatal(err)
	}

	srv := api.NewServer(mgr, cfg.SocketPath)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	cli := api.NewClient(cfg.SocketPath)
	outFile := filepath.Join(tmp, "should-not-exist-yet.yokesession")

	// 1. Export without --yes MUST write NOTHING to -o!
	if err := cmdSessionsExport(context.Background(), cli, []string{"preview-sess", "--no-workspace", "-o", outFile}); err != nil {
		t.Fatalf("cmdSessionsExport preview: %v", err)
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Fatalf("preview gate violated: %s was created without --confirm or --yes!", outFile)
	}

	// 2. Export with --preview --yes -o writes the file cleanly!
	if err := cmdSessionsExport(context.Background(), cli, []string{"preview-sess", "--no-workspace", "--preview", "--yes", "-o", outFile}); err != nil {
		t.Fatalf("cmdSessionsExport --preview --yes: %v", err)
	}
	info, err := os.Stat(outFile)
	if err != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty bundle at %s after --yes, err=%v", outFile, err)
	}
}
