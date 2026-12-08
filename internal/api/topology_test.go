package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/discovery"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/topology"
)

type fakeTmuxCollector struct {
	mu    sync.Mutex
	calls atomic.Int32
	panes []topology.TmuxPane
	err   error
}

func (f *fakeTmuxCollector) ListPanes(ctx context.Context) ([]topology.TmuxPane, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := make([]topology.TmuxPane, len(f.panes))
	copy(out, f.panes)
	return out, nil
}

func TestTopologyEndpointFlagsCacheAndFallback(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	// Seed a native tawl session + a registered external child agent pointing to tmux pane %2.
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "lead",
		Title: "Lead",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	mgr.SetPIDAlive(func(int) bool { return true })
	if _, err := mgr.RegisterExternalAgent(store.RegisterExternalAgentReq{
		ID:         "ext-worker",
		Name:       "Worker",
		Harness:    "codex",
		ParentID:   "lead",
		Cwd:        tmp,
		PID:        5002,
		TmuxTarget: "%2",
	}); err != nil {
		t.Fatalf("RegisterExternalAgent: %v", err)
	}

	fakeTmux := &fakeTmuxCollector{
		panes: []topology.TmuxPane{
			{SessionName: "work", WindowIndex: 0, WindowName: "coordinator", PaneID: "%1", PanePID: 5001, Command: "claude", Cwd: tmp},
			{SessionName: "work", WindowIndex: 1, WindowName: "worker-pane", PaneID: "%2", PanePID: 5002, Command: "codex", Cwd: tmp},
			{SessionName: "work", WindowIndex: 2, WindowName: "plain-sh", PaneID: "%3", PanePID: 5003, Command: "zsh", Cwd: tmp},
		},
	}

	srv := NewServer(mgr, "")
	srv.SetTmuxCollector(fakeTmux)
	srv.SetTopologyCacheTTL(2 * time.Second)
	srv.SetExternalSessionDiscoverer(func() ([]discovery.ExternalSession, error) {
		return []discovery.ExternalSession{
			{
				Harness:    "claude-code",
				ID:         "cc-coord",
				PID:        5001,
				Name:       "Coordinator",
				Status:     "waiting",
				WaitingFor: "permission prompt",
				TmuxTarget: "work:@0.%1",
				UpdatedAt:  time.Now().UTC(),
			},
		}, nil
	})

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli := NewRemoteClient(ts.URL, "")
	ctx := context.Background()

	// 1. Default GET /v1/topology -> inferred=true, shells=true (1 collector call).
	snapDefault, err := cli.GetTopology(ctx, true, true, false)
	if err != nil {
		t.Fatalf("GetTopology(default): %v", err)
	}
	if !snapDefault.TmuxAvailable || snapDefault.Summary.Panes != 3 || snapDefault.Summary.WaitingCount != 1 || snapDefault.Summary.InferredEdges == 0 {
		t.Fatalf("unexpected default snapshot summary: %+v", snapDefault.Summary)
	}
	if got := fakeTmux.calls.Load(); got != 1 {
		t.Fatalf("collector calls=%d want 1", got)
	}

	// 2. ?inferred=false&shells=false within 2s TTL MUST reuse cache (still 1 collector call!) while filtering output.
	snapFiltered, err := cli.GetTopology(ctx, false, false, false)
	if err != nil {
		t.Fatalf("GetTopology(filtered): %v", err)
	}
	if snapFiltered.Summary.Panes != 2 || snapFiltered.Summary.InferredEdges != 0 {
		t.Fatalf("unexpected filtered snapshot summary: %+v", snapFiltered.Summary)
	}
	if got := fakeTmux.calls.Load(); got != 1 {
		t.Fatalf("expected cache hit with collector calls=1, got %d", got)
	}

	// 3. ?refresh=1 MUST bypass cache and invoke collector again.
	snapRefreshed, err := cli.GetTopology(ctx, true, true, true)
	if err != nil {
		t.Fatalf("GetTopology(refresh): %v", err)
	}
	if snapRefreshed.Summary.Panes != 3 {
		t.Fatalf("unexpected refreshed panes=%d", snapRefreshed.Summary.Panes)
	}
	if got := fakeTmux.calls.Load(); got != 2 {
		t.Fatalf("expected refresh to increment collector calls to 2, got %d", got)
	}

	// 4. Verify concurrent requests with mixed flags are race-free.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = cli.GetTopology(ctx, i%2 == 0, i%3 != 0, false)
		}(i)
	}
	wg.Wait()

	// 5. Collector error -> graceful fallback (200 OK, tmux_available=false, tawl sessions preserved).
	fakeTmux.mu.Lock()
	fakeTmux.err = errors.New("no server running")
	fakeTmux.mu.Unlock()

	resp, err := http.Get(ts.URL + "/v1/topology?refresh=1")
	if err != nil {
		t.Fatalf("GET /v1/topology fallback: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on tmux fallback, got %d", resp.StatusCode)
	}
	var snapFallback topology.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snapFallback); err != nil {
		t.Fatalf("decode fallback snapshot: %v", err)
	}
	if snapFallback.TmuxAvailable || snapFallback.TmuxError == "" || snapFallback.Summary.TawlSessions != 1 {
		t.Fatalf("unexpected fallback snapshot: avail=%v err=%q summary=%+v", snapFallback.TmuxAvailable, snapFallback.TmuxError, snapFallback.Summary)
	}
}
