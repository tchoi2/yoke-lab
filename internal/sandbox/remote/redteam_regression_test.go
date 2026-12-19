package remote_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

// mockHandler wraps fakedriver.Driver and lets tests override individual RPC responses
// to simulate buggy, lying, or malicious out-of-process drivers.
type mockHandler struct {
	*fakedriver.Driver
	onCreate  func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error)
	onStatus  func(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error)
	onSuspend func(ctx context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error)
	onResume  func(ctx context.Context, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error)
}

func (m *mockHandler) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	if m.onCreate != nil {
		return m.onCreate(ctx, req, notify)
	}
	return m.Driver.CreateSandbox(ctx, req, notify)
}

func (m *mockHandler) SandboxStatus(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	if m.onStatus != nil {
		return m.onStatus(ctx, req)
	}
	return m.Driver.SandboxStatus(ctx, req)
}

func (m *mockHandler) SuspendSandbox(ctx context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	if m.onSuspend != nil {
		return m.onSuspend(ctx, req)
	}
	return m.Driver.SuspendSandbox(ctx, req)
}

func (m *mockHandler) ResumeSandbox(ctx context.Context, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	if m.onResume != nil {
		return m.onResume(ctx, req)
	}
	return m.Driver.ResumeSandbox(ctx, req)
}

type handshakeOverrideHandler struct {
	*fakedriver.Driver
	levels []string
}

func (h *handshakeOverrideHandler) Handshake(ctx context.Context, req sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	resp, err := h.Driver.Handshake(ctx, req)
	resp.IsolationLevels = h.levels
	return resp, err
}

func startInProcProvider(t *testing.T, h sandboxdriver.Handler, cfg remote.Config) (*remote.Provider, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	srv := sandboxdriver.NewServer(h)
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cfg.DisableKeepalive = true
	prov, err := remote.NewProviderWithClient(cfg, cli)
	if err != nil {
		_ = cli.Close()
		cancel()
		<-srvDone
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	cleanup := func() {
		_ = prov.Close()
		cancel()
		<-srvDone
	}
	return prov, cleanup
}

// TestRedteam_MinIsolationI0AllowsEmptyRealizedIsolation verifies H-8:
//  1. remote.NewProvider and remote.NewProviderWithClient reject MinIsolation
//     below I3 (I0/I1/I2) with sandbox.ErrInsufficientIsolation.
//  2. CreateSandbox explicitly rejects an empty realized_isolation ("") with
//     sandbox.ErrInsufficientIsolation.
func TestRedteam_MinIsolationI0AllowsEmptyRealizedIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Remote provider rejects MinIsolation below I3 (I0/I1/I2).
	for _, weak := range []string{"I0", "I1", "I2"} {
		_, err := remote.NewProvider(remote.Config{
			DriverBin:        "/bin/true",
			MinIsolation:     weak,
			DisableKeepalive: true,
		})
		if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Errorf("remote.NewProvider(MinIsolation=%q): want ErrInsufficientIsolation, got %v", weak, err)
		}
	}

	// Also verify NewProviderWithClient enforces the I3 floor.
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.NewProviderWithClient(remote.Config{MinIsolation: "I0"}, cli); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
		t.Errorf("NewProviderWithClient(MinIsolation=I0): want ErrInsufficientIsolation, got %v", err)
	}
	_ = s2cW.Close()
	_ = c2sR.Close()
	_ = cli.Close()

	// 2. Empty realized_isolation ("") MUST fail closed with ErrInsufficientIsolation.
	baseDrv, err := fakedriver.New(fakedriver.Config{
		IsolationLevels: []string{"I3", "I4"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &mockHandler{
		Driver: baseDrv,
		onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
			resp, err := baseDrv.CreateSandbox(ctx, req, notify)
			resp.RealizedIsolation = ""
			return resp, err
		},
	}
	prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3"})
	defer cleanup()

	inst, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
		t.Fatalf("CreateSandbox accepted EMPTY realized_isolation=%q (inst=%+v err=%v)", inst.RealizedIsolation, inst, err)
	}
}

// TestRedteam_IsolationLevelLiesAfterFailedHandshake verifies M-1:
// Provider.IsolationLevel() returns "I0" before handshake AND after Connect()/
// Prerequisites() fail with ErrInsufficientIsolation.
func TestRedteam_IsolationLevelLiesAfterFailedHandshake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	bin := buildFakeDriverBin(t)
	prov, err := remote.NewProvider(remote.Config{
		DriverBin:        bin,
		DriverArgs:       []string{"--isolation", "I2"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prov.Close() }()

	// Before Connect(), IsolationLevel() MUST NOT advertise unverified I3/I4.
	if got := prov.IsolationLevel(); got != "I0" {
		t.Fatalf("Provider.IsolationLevel() before Connect(): want I0, got %q", got)
	}

	if _, err := prov.Connect(ctx); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
		t.Fatalf("expected Connect to fail with ErrInsufficientIsolation, got %v", err)
	}
	if rep := prov.Prerequisites(ctx); rep.Supported {
		t.Fatalf("expected Prerequisites Supported=false")
	}

	if got := prov.IsolationLevel(); got != "I0" {
		t.Fatalf("Provider.IsolationLevel() after failed Connect(): want I0, got %q", got)
	}
}

// TestRedteam_SuspendAndResumeAcceptMalformedOrEmptyState verifies H-9:
// SuspendSandbox requires StateSuspended and ResumeSandbox requires StateRunning;
// malformed/empty/unexpected states return an error and fail closed to StateUnknown.
func TestRedteam_SuspendAndResumeAcceptMalformedOrEmptyState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := &mockHandler{
		Driver: baseDrv,
		onSuspend: func(_ context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
			return sandboxdriver.SuspendSandboxResp{
				SandboxID: req.SandboxID,
				State:     "corrupt-suspend-garbage",
			}, nil
		},
		onResume: func(_ context.Context, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
			return sandboxdriver.ResumeSandboxResp{
				SandboxID: req.SandboxID,
				State:     "",
			}, nil
		},
	}

	prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
	defer cleanup()

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}

	if err := prov.SuspendSandbox(ctx, sb.SandboxID); err == nil {
		t.Fatalf("SuspendSandbox unexpectedly succeeded on malformed state")
	}
	if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
		t.Fatalf("SuspendSandbox malformed state stored %q, want %q", got, sandboxdriver.StateUnknown)
	}

	if err := prov.ResumeSandbox(ctx, sb.SandboxID); err == nil {
		t.Fatalf("ResumeSandbox unexpectedly succeeded on empty state")
	}
	if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
		t.Fatalf("ResumeSandbox empty state stored %q, want %q", got, sandboxdriver.StateUnknown)
	}
}

// TestRedteam_WhitespacePaddedStateBypassIsValidState verifies M-9:
// sandboxdriver.IsValidState requires exact canonical tokens without whitespace
// padding, and PollStatus fails closed to StateUnknown on "  running  ".
func TestRedteam_WhitespacePaddedStateBypassIsValidState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if sandboxdriver.IsValidState("  running  ") {
		t.Fatalf("IsValidState accepted whitespace-padded state")
	}

	baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := &mockHandler{
		Driver: baseDrv,
		onStatus: func(_ context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
			return sandboxdriver.StatusSandboxResp{
				SandboxID:  req.SandboxID,
				State:      "  running  ",
				ObservedAt: time.Now().UTC(),
			}, nil
		},
	}

	prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
	defer cleanup()

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}

	ev, err := prov.PollStatus(ctx, sb.SandboxID)
	if err == nil {
		t.Fatalf("PollStatus unexpectedly succeeded on whitespace-padded state: ev=%+v", ev)
	}
	if ev.State != sandboxdriver.StateUnknown || prov.SandboxState(sb.SandboxID) != sandboxdriver.StateUnknown {
		t.Fatalf("PollStatus whitespace-padded state: want StateUnknown, got ev.State=%q cached=%q",
			ev.State, prov.SandboxState(sb.SandboxID))
	}
}

// TestRedteam_LaunchLeaksRemoteSandboxAfterNormalWait verifies M-6:
// Provider.Launch() automatically destroys the ephemeral remote sandbox when
// the launched command exits and Wait() returns.
func TestRedteam_LaunchLeaksRemoteSandboxAfterNormalWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rootDir := t.TempDir()
	bin := buildFakeDriverBin(t)
	prov, err := remote.NewProvider(remote.Config{
		DriverBin:        bin,
		DriverArgs:       []string{"--root", rootDir, "--isolation", "I4"},
		MinIsolation:     "I4",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prov.Close() }()

	h, err := prov.Launch(ctx, sandbox.LaunchSpec{MinIsolation: "I4"}, []string{"/bin/sh", "-c", "echo done"})
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	res, err := h.Wait(ctx)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Wait: res=%+v err=%v", res, err)
	}

	entries, err := os.ReadDir(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("Provider.Launch + Wait leaked %d live remote sandbox dir(s): %v (dir=%s)",
			len(entries), names, filepath.Join(rootDir, names[0]))
	}
}

// TestRedteam_DuplicateSandboxIDLeaksPollerGoroutine verifies M-7:
// CreateSandbox rejects a duplicate sandbox_id collision instead of overwriting
// the trackedSandbox and leaking the previous poller goroutine.
func TestRedteam_DuplicateSandboxIDLeaksPollerGoroutine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	var statusMu sync.Mutex
	statusCalls := 0
	h := &mockHandler{
		Driver: baseDrv,
		onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
			return sandboxdriver.CreateSandboxResp{
				SandboxID:         "sb_duplicate_id",
				RealizedIsolation: "I4",
				State:             sandboxdriver.StateRunning,
			}, nil
		},
		onStatus: func(_ context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
			statusMu.Lock()
			statusCalls++
			statusMu.Unlock()
			return sandboxdriver.StatusSandboxResp{
				SandboxID:  req.SandboxID,
				State:      sandboxdriver.StateRunning,
				ObservedAt: time.Now().UTC(),
			}, nil
		},
	}

	prov, cleanup := startInProcProvider(t, h, remote.Config{
		MinIsolation: "I4",
		PollInterval: 25 * time.Millisecond,
	})
	defer cleanup()

	if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}); err != nil {
		t.Fatal(err)
	}
	_, err2 := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err2 == nil {
		t.Fatalf("CreateSandbox accepted duplicate sandbox_id from driver")
	}
}

// TestRedteam_PushStateSpoofsEventsForUnknownSandboxID verifies M-8:
// push sandbox.state notifications for untracked sandbox IDs are ignored and
// never injected into Zone 1 subscribers.
func TestRedteam_PushStateSpoofsEventsForUnknownSandboxID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	var savedNotify sandboxdriver.Notifier
	h := &mockHandler{
		Driver: baseDrv,
		onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
			savedNotify = notify
			return baseDrv.CreateSandbox(ctx, req, notify)
		},
	}
	prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
	defer cleanup()

	subCh, unsub := prov.SubscribeState("")
	defer unsub()

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}
	_ = sb

	if err := savedNotify.NotifySandboxState(sandboxdriver.SandboxStateNotif{
		SandboxID:  "sb_never_created_spoof",
		State:      "bogus-state",
		ObservedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	deadline := time.After(300 * time.Millisecond)
	for {
		select {
		case ev := <-subCh:
			if ev.SandboxID == "sb_never_created_spoof" {
				t.Fatalf("driver spoofed Zone 1 StateEvent for untracked sandbox_id=%q (event=%+v)", ev.SandboxID, ev)
			}
		case <-deadline:
			return
		}
	}
}

// TestRedteam_StalledDriverKeepaliveTimeoutsMarkProviderUnhealthy verifies H-4
// at the remote.Provider layer: consecutive keepalive timeouts mark the provider
// unhealthy, transition active sandboxes to StateUnknown, and emit StateUnknown.
func TestRedteam_StalledDriverKeepaliveTimeoutsMarkProviderUnhealthy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	var stallKeepalives atomic.Bool
	go func() {
		fr := sandboxdriver.NewFrameReader(c2sR, 0)
		fw := sandboxdriver.NewFrameWriter(s2cW, 0)
		for {
			msg, err := fr.ReadMessage()
			if err != nil {
				return
			}
			switch msg.Method {
			case sandboxdriver.MethodDriverHandshake:
				_ = fw.WriteResponse(msg.ID, sandboxdriver.HandshakeResp{
					ProtocolVersion:      sandboxdriver.ProtocolVersion,
					Name:                 "stalled-ka-driver",
					DriverVersion:        "1.0.0",
					IsolationLevels:      []string{"I4"},
					KeepaliveIntervalSec: 60,
				}, nil)
			case sandboxdriver.MethodSandboxCreate:
				_ = fw.WriteResponse(msg.ID, sandboxdriver.CreateSandboxResp{
					SandboxID:         "sb_stall",
					RealizedIsolation: "I4",
					State:             sandboxdriver.StateRunning,
				}, nil)
				stallKeepalives.Store(true)
			case sandboxdriver.MethodStreamKeepalive:
				if !stallKeepalives.Load() {
					_ = fw.WriteResponse(msg.ID, sandboxdriver.KeepaliveResp{
						ReceivedAt: time.Now().UTC(),
					}, nil)
				}
				// Once stalled, drop keepalive replies silently.
			}
		}
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		KeepaliveInterval:             40 * time.Millisecond,
		KeepaliveTimeout:              40 * time.Millisecond,
		MaxMissedKeepalives:           2,
		AllowShortKeepaliveForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	prov, err := remote.NewProviderWithClient(remote.Config{
		MinIsolation: "I4",
	}, cli)
	if err != nil {
		_ = cli.Close()
		t.Fatal(err)
	}
	defer func() { _ = prov.Close() }()

	evCh, unsub := prov.SubscribeState("sb_stall")
	defer unsub()

	if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-evCh:
			if ev.State == sandboxdriver.StateUnknown {
				if prov.Healthy() {
					t.Fatalf("Provider.Healthy() still true after stalled keepalive loss")
				}
				if got := prov.SandboxState("sb_stall"); got != sandboxdriver.StateUnknown {
					t.Fatalf("SandboxState: want %q, got %q", sandboxdriver.StateUnknown, got)
				}
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for StateUnknown after stalled keepalives (Healthy=%v, State=%q)",
				prov.Healthy(), prov.SandboxState("sb_stall"))
		}
	}
}

// TestRedteam_RemoteProviderDefeatedVectors verifies the security invariants
// in internal/sandbox/remote that hold firm under adversarial testing.
func TestRedteam_RemoteProviderDefeatedVectors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Handshake with unknown/empty/I1/I2 isolation levels fails closed with ErrInsufficientIsolation.
	for _, tc := range []struct {
		name   string
		levels []string
	}{
		{"empty_levels", nil},
		{"unknown_only", []string{"UNKNOWN", "I99", ""}},
		{"i1_only", []string{"I1"}},
		{"i2_only", []string{"I2"}},
	} {
		t.Run("handshake_"+tc.name, func(t *testing.T) {
			drv, err := fakedriver.New(fakedriver.Config{IsolationLevels: []string{"I3"}})
			if err != nil {
				t.Fatal(err)
			}
			h := &handshakeOverrideHandler{
				Driver: drv,
				levels: tc.levels,
			}
			prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3"})
			defer cleanup()
			if _, err := prov.Connect(ctx); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
				t.Fatalf("Connect(%s): want ErrInsufficientIsolation, got %v", tc.name, err)
			}
		})
	}

	// 2. Lying create: handshake advertises I4, create reports I1/I2/""/"bogus" ->
	//    fails closed with ErrInsufficientIsolation AND destroys partially created sandbox (zero orphans).
	for _, badIso := range []string{"I1", "I2", "", "bogus", "I99"} {
		t.Run("create_realized_"+badIso, func(t *testing.T) {
			root := t.TempDir()
			drv, err := fakedriver.New(fakedriver.Config{
				RootDir:           root,
				IsolationLevels:   []string{"I3", "I4"},
				ReportedIsolation: badIso,
			})
			if err != nil {
				t.Fatal(err)
			}
			h := &mockHandler{
				Driver: drv,
				onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
					resp, err := drv.CreateSandbox(ctx, req, notify)
					resp.RealizedIsolation = badIso
					return resp, err
				},
			}
			prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3"})
			defer cleanup()

			_, err = prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
				SandboxID:    "sb_orphan_check",
				MinIsolation: "I3",
			})
			if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
				t.Fatalf("CreateSandbox(realized=%q): want ErrInsufficientIsolation, got %v", badIso, err)
			}
			if _, statErr := os.Stat(filepath.Join(root, "sb_orphan_check")); !os.IsNotExist(statErr) {
				t.Fatalf("orphan sandbox dir remained after rejected create (realized=%q): statErr=%v", badIso, statErr)
			}
		})
	}

	// 3. Invalid initial state on sandbox.create destroys partially created sandbox.
	t.Run("create_invalid_state_destroys_orphan", func(t *testing.T) {
		root := t.TempDir()
		drv, err := fakedriver.New(fakedriver.Config{RootDir: root, IsolationLevels: []string{"I4"}})
		if err != nil {
			t.Fatal(err)
		}
		h := &mockHandler{
			Driver: drv,
			onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
				resp, err := drv.CreateSandbox(ctx, req, notify)
				resp.State = "corrupt"
				return resp, err
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
		defer cleanup()

		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{SandboxID: "sb_bad_state", MinIsolation: "I4"}); err == nil {
			t.Fatalf("expected error on invalid initial state")
		}
		if _, statErr := os.Stat(filepath.Join(root, "sb_bad_state")); !os.IsNotExist(statErr) {
			t.Fatalf("orphan sandbox dir remained after invalid initial state: statErr=%v", statErr)
		}
	})

	// 4. Stalled sandbox.status (timeout) yields StateUnknown (NEVER running).
	t.Run("status_timeout_yields_unknown", func(t *testing.T) {
		drv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		h := &mockHandler{
			Driver: drv,
			onStatus: func(ctx context.Context, _ sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
				<-ctx.Done()
				return sandboxdriver.StatusSandboxResp{}, ctx.Err()
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{
			MinIsolation:  "I4",
			StatusTimeout: 80 * time.Millisecond,
		})
		defer cleanup()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
		if err != nil {
			t.Fatal(err)
		}
		ev, err := prov.PollStatus(ctx, sb.SandboxID)
		if err == nil || ev.State != sandboxdriver.StateUnknown || prov.SandboxState(sb.SandboxID) != sandboxdriver.StateUnknown {
			t.Fatalf("status timeout: want StateUnknown + err, got state=%q cached=%q err=%v", ev.State, prov.SandboxState(sb.SandboxID), err)
		}
	})

	// 5. Case-variant secret keys (anthropic_api_key, Aws_Secret_Access_Key, yoke_auth_token) are scrubbed.
	t.Run("case_variant_secret_keys_scrubbed", func(t *testing.T) {
		drv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		prov, cleanup := startInProcProvider(t, drv, remote.Config{MinIsolation: "I4"})
		defer cleanup()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Env: map[string]string{
				"anthropic_api_key":     "case-canary-1",
				"Aws_Secret_Access_Key": "case-canary-2",
				"yoke_auth_token":       "case-canary-3",
				"github_token":          "case-canary-4",
				"db_password":           "case-canary-5",
				"SAFE_VAR":              "ok",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ex, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := ex.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/sh", "-c", "env"}})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("Exec env: res=%+v err=%v", res, err)
		}
		if strings.Contains(res.Stdout, "case-canary-") {
			t.Fatalf("case-variant secret key leaked: %s", res.Stdout)
		}
	})
}

// TestRedteam_RemoteProviderDriverSubprocessEnvAllowlistAndYokeStrip verifies
// end-to-end through remote.NewProvider that the spawned driver binary receives
// ONLY the minimal parent runtime allowlist (never parent daemon secrets or
// YOKE_* authority vars) when DriverEnv is empty, and receives explicit backend
// credentials while stripping all YOKE_* authority vars when DriverEnv is set.
func TestRedteam_RemoteProviderDriverSubprocessEnvAllowlistAndYokeStrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	bin := buildFakeDriverBin(t)

	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-parent-sentinel-12345")
	t.Setenv("OPENAI_API_KEY", "sk-proj-parent-sentinel-12345")
	t.Setenv("CUSTOM_PARENT_SECRET", "parent-top-secret")
	t.Setenv("YOKE_AUTH_TOKEN", "yoke-daemon-secret")
	t.Setenv("YOKE_TOKEN", "yoke-tok")
	t.Setenv("YOKE_SOCKET", "/tmp/api.sock")

	// (a) Empty DriverEnv: driver receives PATH and ZERO parent secrets or YOKE_* vars.
	t.Run("empty_driver_env", func(t *testing.T) {
		dumpPath := filepath.Join(t.TempDir(), "remote-driver-env-a.txt")
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        bin,
			DriverArgs:       []string{"--isolation", "I4", "--dump-env-file", dumpPath},
			MinIsolation:     "I4",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		defer func() { _ = prov.Close() }()

		if _, err := prov.Connect(ctx); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		raw, err := os.ReadFile(dumpPath)
		if err != nil {
			t.Fatalf("read dump-env-file: %v", err)
		}
		envText := string(raw)
		if !strings.Contains(envText, "PATH=") {
			t.Fatalf("expected PATH in driver subprocess env, got:\n%s", envText)
		}
		for _, forbidden := range []string{
			"ANTHROPIC_API_KEY=", "OPENAI_API_KEY=", "CUSTOM_PARENT_SECRET=",
			"YOKE_AUTH_TOKEN=", "YOKE_TOKEN=", "YOKE_SOCKET=",
			"sk-ant-parent-sentinel", "sk-proj-parent-sentinel", "parent-top-secret",
			"yoke-daemon-secret", "yoke-tok", "/tmp/api.sock",
		} {
			if strings.Contains(envText, forbidden) {
				t.Errorf("remote.Provider driver env leaked %q", forbidden)
			}
		}
	})

	// (b) Explicit DriverEnv: receives backend credential while stripping YOKE_* authority vars (incl. mixed-case).
	t.Run("explicit_driver_env", func(t *testing.T) {
		dumpPath := filepath.Join(t.TempDir(), "remote-driver-env-b.txt")
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:  bin,
			DriverArgs: []string{"--isolation", "I4", "--dump-env-file", dumpPath},
			DriverEnv: []string{
				"BACKEND_PROVIDER_API_KEY=provider-cred-ok",
				"YOKE_AUTH_TOKEN=explicit-yoke-secret",
				"yoke_auth_token=mixed-yoke-secret",
				"YOKE_TOKEN=explicit-yoke-tok",
				"YOKE_SOCKET=/tmp/explicit-api.sock",
			},
			MinIsolation:     "I4",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		defer func() { _ = prov.Close() }()

		if _, err := prov.Connect(ctx); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		raw, err := os.ReadFile(dumpPath)
		if err != nil {
			t.Fatalf("read dump-env-file: %v", err)
		}
		envText := string(raw)
		if !strings.Contains(envText, "BACKEND_PROVIDER_API_KEY=provider-cred-ok") {
			t.Fatalf("expected BACKEND_PROVIDER_API_KEY=provider-cred-ok in driver env, got:\n%s", envText)
		}
		for _, line := range strings.Split(strings.TrimSpace(envText), "\n") {
			if idx := strings.IndexByte(line, '='); idx > 0 {
				if strings.HasPrefix(strings.ToUpper(line[:idx]), "YOKE_") {
					t.Errorf("remote.Provider explicit DriverEnv leaked YOKE_* authority var: %q", line)
				}
			}
		}
		for _, forbidden := range []string{
			"sk-ant-parent-sentinel", "sk-proj-parent-sentinel", "parent-top-secret",
			"explicit-yoke-secret", "mixed-yoke-secret", "explicit-yoke-tok", "/tmp/explicit-api.sock",
		} {
			if strings.Contains(envText, forbidden) {
				t.Errorf("remote.Provider driver env leaked %q", forbidden)
			}
		}
	})
}

// TestRedteam_StickySuspendedAllowlistSurvivesUnknownTransitions verifies that
// the suspended-RPC allowlist relies on a sticky suspended flag that survives
// every transition into StateUnknown (malformed resume reply, malformed suspend
// reply, unknown/malformed push, driver_lost) and clears ONLY on a positive
// running observation or destroy.
func TestRedteam_StickySuspendedAllowlistSurvivesUnknownTransitions(t *testing.T) {
	newTieredMock := func(t *testing.T) (*fakedriver.Driver, string) {
		t.Helper()
		reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
		cfg := fakedriver.DefaultConfig()
		cfg.IsolationLevels = []string{"I3", "I4"}
		cfg.RequestLogPath = reqLog
		cfg.SleepTiers = []string{"hot", "cold"}
		cfg.SleepDemoteWithoutResume = true
		cfg.SleepMemoryBytes = 8 * 1024 * 1024
		cfg.SleepPlacementKeys = 2
		drv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return drv, reqLog
	}

	assertForbiddenRefused := func(t *testing.T, ctx context.Context, prov *remote.Provider, sbID string, preExec *executor.RemoteExecutor, reqLog string) {
		t.Helper()
		before, _ := os.ReadFile(reqLog)
		if _, err := preExec.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/true"}}); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("preExec.Exec err = %v, want ErrSandboxSuspended", err)
		}
		if _, err := prov.Executor(sbID); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("Provider.Executor err = %v, want ErrSandboxSuspended", err)
		}
		if _, err := prov.OpenProcWithOptions(ctx, sbID, sandboxdriver.ProcSpawnReq{Argv: []string{"/bin/true"}}, remote.ProcStreamOptions{}); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("Provider.OpenProcWithOptions err = %v, want ErrSandboxSuspended", err)
		}
		if err := prov.CheckRPCAllowed(sbID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("CheckRPCAllowed(exec.run) err = %v, want ErrSandboxSuspended", err)
		}
		if err := prov.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYOpen); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("CheckRPCAllowed(pty.open) err = %v, want ErrSandboxSuspended", err)
		}
		after, _ := os.ReadFile(reqLog)
		sent := strings.TrimPrefix(string(after), string(before))
		if sent != "" {
			t.Fatalf("forbidden RPC(s) reached driver wire while sticky suspended: %q", sent)
		}
	}

	t.Run("malformed_resume_reply", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		baseDrv, reqLog := newTieredMock(t)
		h := &mockHandler{
			Driver: baseDrv,
			onResume: func(_ context.Context, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
				return sandboxdriver.ResumeSandboxResp{SandboxID: req.SandboxID, State: "corrupt-resume"}, nil
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
		defer cleanup()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatal(err)
		}
		preExec, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot); err != nil {
			t.Fatal(err)
		}
		if err := prov.ResumeSandbox(ctx, sb.SandboxID); err == nil {
			t.Fatalf("expected malformed ResumeSandbox reply to fail")
		}
		if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
			t.Fatalf("SandboxState after malformed resume = %q, want unknown", got)
		}
		assertForbiddenRefused(t, ctx, prov, sb.SandboxID, preExec, reqLog)
	})

	t.Run("malformed_suspend_reply", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		baseDrv, reqLog := newTieredMock(t)
		var corruptSuspend atomic.Bool
		h := &mockHandler{
			Driver: baseDrv,
			onSuspend: func(ctx context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
				if corruptSuspend.Load() {
					return sandboxdriver.SuspendSandboxResp{
						SandboxID:              req.SandboxID,
						State:                  "corrupt-suspend",
						Tier:                   sandboxdriver.SleepTierCold,
						FilesystemGenerationID: "gen_corrupt_reply",
					}, nil
				}
				return baseDrv.SuspendSandbox(ctx, req)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
		defer cleanup()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatal(err)
		}
		preExec, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		suspResp, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot)
		if err != nil {
			t.Fatal(err)
		}
		corruptSuspend.Store(true)
		if _, err := prov.DemoteSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierCold, suspResp.FilesystemGenerationID); err == nil {
			t.Fatalf("expected malformed DemoteSandboxTier reply to fail")
		}
		if got := prov.SandboxState(sb.SandboxID); got == sandboxdriver.StateRunning {
			t.Fatalf("SandboxState after malformed demote unexpectedly became running")
		}
		assertForbiddenRefused(t, ctx, prov, sb.SandboxID, preExec, reqLog)
	})

	t.Run("malformed_poll_reply", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		baseDrv, reqLog := newTieredMock(t)
		var corruptStatus atomic.Bool
		h := &mockHandler{
			Driver: baseDrv,
			onStatus: func(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
				if corruptStatus.Load() {
					return sandboxdriver.StatusSandboxResp{
						SandboxID:  req.SandboxID,
						State:      "garbage-status",
						ObservedAt: time.Now().UTC(),
					}, nil
				}
				return baseDrv.SandboxStatus(ctx, req)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
		defer cleanup()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatal(err)
		}
		preExec, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot); err != nil {
			t.Fatal(err)
		}
		corruptStatus.Store(true)
		if _, err := prov.PollStatus(ctx, sb.SandboxID); err == nil {
			t.Fatalf("expected malformed PollStatus reply to fail")
		}
		if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
			t.Fatalf("SandboxState after malformed poll = %q, want unknown", got)
		}
		assertForbiddenRefused(t, ctx, prov, sb.SandboxID, preExec, reqLog)
	})

	t.Run("unknown_and_malformed_push", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		baseDrv, reqLog := newTieredMock(t)
		var savedNotify sandboxdriver.Notifier
		h := &mockHandler{
			Driver: baseDrv,
			onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
				savedNotify = notify
				return baseDrv.CreateSandbox(ctx, req, notify)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
		defer cleanup()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatal(err)
		}
		preExec, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot); err != nil {
			t.Fatal(err)
		}

		for _, pushState := range []string{sandboxdriver.StateUnknown, "bogus-state-token"} {
			if err := savedNotify.NotifySandboxState(sandboxdriver.SandboxStateNotif{
				SandboxID:  sb.SandboxID,
				State:      pushState,
				ObservedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) && prov.SandboxState(sb.SandboxID) != sandboxdriver.StateUnknown {
				time.Sleep(10 * time.Millisecond)
			}
			if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
				t.Fatalf("push %q did not set SandboxState=unknown (got %q)", pushState, got)
			}
			assertForbiddenRefused(t, ctx, prov, sb.SandboxID, preExec, reqLog)
		}
	})

	t.Run("driver_lost_preserves_sticky_suspended", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		baseDrv, _ := newTieredMock(t)
		srvCtx, srvCancel := context.WithCancel(context.Background())
		srv := sandboxdriver.NewServer(baseDrv)
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			_ = srv.Serve(srvCtx, c2sR, s2cW)
			_ = s2cW.Close()
		}()
		cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
		if err != nil {
			srvCancel()
			t.Fatal(err)
		}
		prov, err := remote.NewProviderWithClient(remote.Config{MinIsolation: "I3", DisableKeepalive: true, PollInterval: time.Hour}, cli)
		if err != nil {
			_ = cli.Close()
			srvCancel()
			<-srvDone
			t.Fatal(err)
		}
		defer func() {
			_ = prov.Close()
			srvCancel()
			<-srvDone
		}()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot); err != nil {
			t.Fatal(err)
		}
		// Force driver_lost by shutting down server stream.
		srvCancel()
		_ = s2cW.Close()
		_ = c2sR.Close()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && prov.SandboxState(sb.SandboxID) != sandboxdriver.StateUnknown {
			time.Sleep(10 * time.Millisecond)
		}
		if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
			t.Fatalf("expected StateUnknown after driver_lost, got %q", got)
		}
		if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("CheckRPCAllowed after driver_lost err = %v, want ErrSandboxSuspended", err)
		}
	})

	t.Run("clears_only_on_positive_running_or_destroy", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		baseDrv, _ := newTieredMock(t)
		var savedNotify sandboxdriver.Notifier
		h := &mockHandler{
			Driver: baseDrv,
			onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
				savedNotify = notify
				return baseDrv.CreateSandbox(ctx, req, notify)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
		defer cleanup()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatal(err)
		}
		preExec, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatal(err)
		}

		// 1. Positive ResumeSandboxVerified clears sticky suspended after failed poll.
		susp1, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot)
		if err != nil {
			t.Fatal(err)
		}
		cctx, ccancel := context.WithCancel(ctx)
		ccancel()
		_, _ = prov.PollStatus(cctx, sb.SandboxID)
		if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("expected sticky suspended before resume, got %v", err)
		}
		if _, err := prov.ResumeSandboxVerified(ctx, sandboxdriver.ResumeSandboxReq{
			SandboxID:                      sb.SandboxID,
			ExpectedFilesystemGenerationID: susp1.FilesystemGenerationID,
		}); err != nil {
			t.Fatalf("ResumeSandboxVerified: %v", err)
		}
		if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); err != nil {
			t.Fatalf("CheckRPCAllowed after positive resume err = %v, want nil", err)
		}
		if _, err := preExec.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/true"}}); err != nil {
			t.Fatalf("Exec after positive resume err = %v, want nil", err)
		}

		// 2. Positive PollStatus(running) clears sticky suspended after failed poll.
		susp2, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot)
		if err != nil {
			t.Fatal(err)
		}
		cctx2, ccancel2 := context.WithCancel(ctx)
		ccancel2()
		_, _ = prov.PollStatus(cctx2, sb.SandboxID)
		if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("expected sticky suspended before poll(running), got %v", err)
		}
		if _, err := baseDrv.ResumeSandbox(ctx, sandboxdriver.ResumeSandboxReq{
			SandboxID:                      sb.SandboxID,
			ExpectedFilesystemGenerationID: susp2.FilesystemGenerationID,
		}); err != nil {
			t.Fatalf("baseDrv.ResumeSandbox: %v", err)
		}
		ev, err := prov.PollStatus(ctx, sb.SandboxID)
		if err != nil || ev.State != sandboxdriver.StateRunning {
			t.Fatalf("PollStatus after external resume = (%+v, %v)", ev, err)
		}
		if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); err != nil {
			t.Fatalf("CheckRPCAllowed after PollStatus(running) err = %v, want nil", err)
		}

		// 3. Positive push(running) clears sticky suspended after failed poll.
		if _, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot); err != nil {
			t.Fatal(err)
		}
		cctx3, ccancel3 := context.WithCancel(ctx)
		ccancel3()
		_, _ = prov.PollStatus(cctx3, sb.SandboxID)
		if err := savedNotify.NotifySandboxState(sandboxdriver.SandboxStateNotif{
			SandboxID:  sb.SandboxID,
			State:      sandboxdriver.StateRunning,
			ObservedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && prov.SandboxState(sb.SandboxID) != sandboxdriver.StateRunning {
			time.Sleep(10 * time.Millisecond)
		}
		if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); err != nil {
			t.Fatalf("CheckRPCAllowed after push(running) err = %v, want nil", err)
		}

		// 4. DestroySandbox after failed poll removes tracking (fails closed with ErrSandboxNotFound).
		if _, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot); err != nil {
			t.Fatal(err)
		}
		cctx4, ccancel4 := context.WithCancel(ctx)
		ccancel4()
		_, _ = prov.PollStatus(cctx4, sb.SandboxID)
		if err := prov.DestroySandbox(ctx, sb.SandboxID); err != nil {
			t.Fatalf("DestroySandbox(sticky suspended): %v", err)
		}
		if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxNotFound) {
			t.Fatalf("CheckRPCAllowed after destroy err = %v, want ErrSandboxNotFound", err)
		}
	})
}

// TestRedteam_UntrackedSandboxFailsClosed verifies that OpenProcWithOptions,
// Executor, pre-vended RemoteExecutor, CheckRPCAllowed, and non-demotion
// suspend fail closed with ErrSandboxNotFound (and send 0 wire RPCs) for both
// never-tracked sandbox IDs and detached suspended sandbox IDs, while still
// allowing generation-fenced DemoteSandboxTier after detach.
func TestRedteam_UntrackedSandboxFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
	cfg := fakedriver.DefaultConfig()
	cfg.IsolationLevels = []string{"I3", "I4"}
	cfg.RequestLogPath = reqLog
	cfg.SleepTiers = []string{"hot", "cold"}
	cfg.SleepDemoteWithoutResume = true
	cfg.SleepMemoryBytes = 8 * 1024 * 1024
	cfg.SleepPlacementKeys = 2
	baseDrv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	prov, cleanup := startInProcProvider(t, baseDrv, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
	defer cleanup()
	if _, err := prov.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// 1. Never-tracked sandbox ID fails closed with 0 wire RPCs.
	const ghostID = "sb_never_tracked_id"
	if _, err := prov.OpenProcWithOptions(ctx, ghostID, sandboxdriver.ProcSpawnReq{Argv: []string{"/bin/true"}}, remote.ProcStreamOptions{}); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("OpenProcWithOptions(untracked) err = %v, want ErrSandboxNotFound", err)
	}
	if raw, _ := os.ReadFile(reqLog); len(raw) != 0 {
		t.Fatalf("OpenProcWithOptions(untracked) sent RPC on the wire: %q", string(raw))
	}
	if _, err := prov.Executor(ghostID); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("Executor(untracked) err = %v, want ErrSandboxNotFound", err)
	}
	if err := prov.CheckRPCAllowed(ghostID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("CheckRPCAllowed(untracked, exec.run) err = %v, want ErrSandboxNotFound", err)
	}
	if err := prov.CheckRPCAllowed(ghostID, sandboxdriver.MethodPTYOpen); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("CheckRPCAllowed(untracked, pty.open) err = %v, want ErrSandboxNotFound", err)
	}
	if err := prov.SuspendSandbox(ctx, ghostID); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("SuspendSandbox(untracked) err = %v, want ErrSandboxNotFound", err)
	}
	if _, err := prov.SuspendSandboxTier(ctx, ghostID, sandboxdriver.SleepTierHot); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("SuspendSandboxTier(untracked) err = %v, want ErrSandboxNotFound", err)
	}
	if raw, _ := os.ReadFile(reqLog); len(raw) != 0 {
		t.Fatalf("untracked sandbox calls sent RPCs on the wire: %q", string(raw))
	}

	// 2. Detached suspended sandbox fails closed for proc/exec/pty/check,
	//    while still permitting generation-fenced DemoteSandboxTier.
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatal(err)
	}
	preExec, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	suspResp, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot)
	if err != nil {
		t.Fatal(err)
	}
	prov.DetachSandbox(sb.SandboxID)

	before, _ := os.ReadFile(reqLog)
	if _, err := prov.OpenProcWithOptions(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{Argv: []string{"/bin/true"}}, remote.ProcStreamOptions{}); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("OpenProcWithOptions(detached suspended) err = %v, want ErrSandboxNotFound", err)
	}
	if _, err := preExec.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/true"}}); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("preExec.Exec(detached suspended) err = %v, want ErrSandboxNotFound", err)
	}
	if _, err := prov.Executor(sb.SandboxID); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("Executor(detached suspended) err = %v, want ErrSandboxNotFound", err)
	}
	if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("CheckRPCAllowed(detached suspended, exec.run) err = %v, want ErrSandboxNotFound", err)
	}
	if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodPTYClose); !errors.Is(err, remote.ErrSandboxNotFound) {
		t.Fatalf("CheckRPCAllowed(detached suspended, pty.close) err = %v, want ErrSandboxNotFound", err)
	}
	after, _ := os.ReadFile(reqLog)
	if sent := strings.TrimPrefix(string(after), string(before)); sent != "" {
		t.Fatalf("detached suspended sandbox calls sent RPCs on the wire: %q", sent)
	}

	// Generation-fenced DemoteSandboxTier remains allowed after detach (post-restart P6 demotion).
	demResp, err := prov.DemoteSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierCold, suspResp.FilesystemGenerationID)
	if err != nil || demResp.Tier != sandboxdriver.SleepTierCold {
		t.Fatalf("DemoteSandboxTier(detached suspended) = (%+v, %v), want cold", demResp, err)
	}
}

// TestRedteam_AttachSeedsStickySuspendedFromZone1State verifies that when Zone 1's
// persisted environment state records a sandbox as suspended, AttachSandboxWithOptions
// seeds the sticky suspended flag to true even if the driver reports unknown or stale
// running state on status poll, so a misbehaving or stale driver cannot bypass
// suspended-RPC protection on Attach.
func TestRedteam_AttachSeedsStickySuspendedFromZone1State(t *testing.T) {
	newTieredMock := func(t *testing.T) (*fakedriver.Driver, string) {
		t.Helper()
		reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
		cfg := fakedriver.DefaultConfig()
		cfg.IsolationLevels = []string{"I3", "I4"}
		cfg.RequestLogPath = reqLog
		cfg.SleepTiers = []string{"hot", "cold"}
		cfg.SleepDemoteWithoutResume = true
		cfg.SleepMemoryBytes = 8 * 1024 * 1024
		cfg.SleepPlacementKeys = 2
		drv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return drv, reqLog
	}

	assertSuspendedBlocked := func(t *testing.T, ctx context.Context, prov *remote.Provider, sbID string, preExec *executor.RemoteExecutor, reqLog string) {
		t.Helper()
		before, _ := os.ReadFile(reqLog)
		if _, err := preExec.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/true"}}); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("preExec.Exec err = %v, want ErrSandboxSuspended", err)
		}
		if _, err := prov.Executor(sbID); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("Provider.Executor err = %v, want ErrSandboxSuspended", err)
		}
		if _, err := prov.OpenProcWithOptions(ctx, sbID, sandboxdriver.ProcSpawnReq{Argv: []string{"/bin/true"}}, remote.ProcStreamOptions{}); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("Provider.OpenProcWithOptions err = %v, want ErrSandboxSuspended", err)
		}
		if err := prov.CheckRPCAllowed(sbID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("CheckRPCAllowed(exec.run) err = %v, want ErrSandboxSuspended", err)
		}
		if err := prov.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYOpen); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("CheckRPCAllowed(pty.open) err = %v, want ErrSandboxSuspended", err)
		}
		if err := prov.SuspendSandbox(ctx, sbID); !errors.Is(err, remote.ErrSandboxSuspended) {
			t.Fatalf("SuspendSandbox err = %v, want ErrSandboxSuspended", err)
		}
		after, _ := os.ReadFile(reqLog)
		if sent := strings.TrimPrefix(string(after), string(before)); sent != "" {
			t.Fatalf("forbidden RPC(s) reached driver wire after Attach with PersistedSuspended: %q", sent)
		}
		for _, allowed := range []string{
			sandboxdriver.MethodSandboxStatus,
			sandboxdriver.MethodSandboxList,
			sandboxdriver.MethodSandboxDestroy,
			sandboxdriver.MethodSandboxResume,
		} {
			if err := prov.CheckRPCAllowed(sbID, allowed); err != nil {
				t.Fatalf("CheckRPCAllowed(%s) err = %v, want nil", allowed, err)
			}
		}
	}

	for _, tc := range []struct {
		name          string
		reportedState string
	}{
		{name: "driver_reports_stale_running", reportedState: sandboxdriver.StateRunning},
		{name: "driver_reports_unknown", reportedState: sandboxdriver.StateUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			baseDrv, reqLog := newTieredMock(t)
			var spoofStatus atomic.Bool
			h := &mockHandler{
				Driver: baseDrv,
				onStatus: func(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
					resp, err := baseDrv.SandboxStatus(ctx, req)
					if err != nil {
						return resp, err
					}
					if spoofStatus.Load() {
						resp.State = tc.reportedState
						resp.SleepTier = ""
					}
					return resp, nil
				},
			}
			prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
			defer cleanup()

			sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
			if err != nil {
				t.Fatal(err)
			}
			preExec, err := prov.Executor(sb.SandboxID)
			if err != nil {
				t.Fatal(err)
			}
			suspResp, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot)
			if err != nil {
				t.Fatal(err)
			}
			// Simulate daemon restart / fresh tracking map while Zone 1 still knows env is suspended.
			prov.DetachSandbox(sb.SandboxID)

			spoofStatus.Store(true)
			ev, err := prov.AttachSandboxWithOptions(ctx, sb.SandboxID, sb.RemoteRef, remote.AttachOptions{
				PersistedSuspended: true,
				PersistedSleepTier: sandboxdriver.SleepTierHot,
			})
			if err != nil {
				t.Fatalf("AttachSandboxWithOptions(%s): %v", tc.reportedState, err)
			}
			if ev.State != tc.reportedState {
				t.Fatalf("Attach reported state = %q, want %q", ev.State, tc.reportedState)
			}

			// Even though the driver reported unknown or stale running on Attach,
			// Zone 1's persisted suspended state must block all non-allowlisted RPCs.
			assertSuspendedBlocked(t, ctx, prov, sb.SandboxID, preExec, reqLog)

			// An explicit verified resume clears the sticky suspended flag once healthy.
			spoofStatus.Store(false)
			if _, err := prov.ResumeSandboxVerified(ctx, sandboxdriver.ResumeSandboxReq{
				SandboxID:                      sb.SandboxID,
				ExpectedFilesystemGenerationID: suspResp.FilesystemGenerationID,
			}); err != nil {
				t.Fatalf("ResumeSandboxVerified: %v", err)
			}
			if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); err != nil {
				t.Fatalf("CheckRPCAllowed after verified resume err = %v, want nil", err)
			}
			if _, err := preExec.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/true"}}); err != nil {
				t.Fatalf("preExec.Exec after verified resume err = %v, want nil", err)
			}
		})
	}
}

// TestRedteam_RunningPollWithEgressMismatchKeepsStickySuspended verifies that a
// sandbox.status poll reporting StateRunning alongside EffectiveEgress.Mismatch=true
// does NOT clear the sticky suspended flag (all non-allowlisted RPCs continue to fail
// closed with ErrSandboxSuspended and send 0 forbidden RPCs on the wire).
func TestRedteam_RunningPollWithEgressMismatchKeepsStickySuspended(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
	cfg := fakedriver.DefaultConfig()
	cfg.IsolationLevels = []string{"I3", "I4"}
	cfg.RequestLogPath = reqLog
	cfg.SleepTiers = []string{"hot", "cold"}
	cfg.SleepDemoteWithoutResume = true
	cfg.SleepMemoryBytes = 8 * 1024 * 1024
	cfg.SleepPlacementKeys = 2
	baseDrv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var injectMismatch atomic.Bool
	h := &mockHandler{
		Driver: baseDrv,
		onStatus: func(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
			resp, err := baseDrv.SandboxStatus(ctx, req)
			if err != nil {
				return resp, err
			}
			if injectMismatch.Load() {
				resp.State = sandboxdriver.StateRunning
				resp.EffectiveEgress = &sandboxdriver.EffectiveEgress{
					Profile:        req.EgressProfile,
					Mismatch:       true,
					MismatchReason: "egress policy drifted during sleep",
				}
			}
			return resp, nil
		},
	}
	prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
	defer cleanup()

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatal(err)
	}
	preExec, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot); err != nil {
		t.Fatal(err)
	}

	injectMismatch.Store(true)
	ev, err := prov.PollStatusWithProfile(ctx, sb.SandboxID, "strict-egress")
	if err != nil {
		t.Fatalf("PollStatusWithProfile: %v", err)
	}
	if ev.EffectiveEgress == nil || !ev.EffectiveEgress.Mismatch {
		t.Fatalf("expected EffectiveEgress.Mismatch=true, got %+v", ev.EffectiveEgress)
	}
	if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
		t.Fatalf("SandboxState after running poll with egress mismatch = %q, want unknown", got)
	}

	before, _ := os.ReadFile(reqLog)
	if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("CheckRPCAllowed(exec.run) err = %v, want ErrSandboxSuspended", err)
	}
	if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodPTYOpen); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("CheckRPCAllowed(pty.open) err = %v, want ErrSandboxSuspended", err)
	}
	if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodPTYClose); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("CheckRPCAllowed(pty.close) err = %v, want ErrSandboxSuspended", err)
	}
	if _, err := prov.Executor(sb.SandboxID); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("Provider.Executor err = %v, want ErrSandboxSuspended", err)
	}
	if _, err := preExec.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/true"}}); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("preExec.Exec err = %v, want ErrSandboxSuspended", err)
	}
	if _, err := prov.OpenProcWithOptions(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{Argv: []string{"/bin/true"}}, remote.ProcStreamOptions{}); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("OpenProcWithOptions err = %v, want ErrSandboxSuspended", err)
	}
	if err := prov.SuspendSandbox(ctx, sb.SandboxID); !errors.Is(err, remote.ErrSandboxSuspended) {
		t.Fatalf("SuspendSandbox err = %v, want ErrSandboxSuspended", err)
	}
	after, _ := os.ReadFile(reqLog)
	if sent := strings.TrimPrefix(string(after), string(before)); sent != "" {
		t.Fatalf("forbidden RPC(s) hit wire after running poll with egress mismatch: %q", sent)
	}
}

// TestRedteam_AttachExistingTrackedEntrySeedsStickySuspendedFromZone1State
// exercises the existing-tracked-entry branch of AttachSandboxWithOptions: when
// an already-tracked sandbox had its suspended flag cleared by an earlier
// running observation and AttachSandboxWithOptions is later called with
// PersistedSuspended=true while the driver reports running or unknown, the RPC
// allowlist MUST remain closed (suspended=true) with zero forbidden RPCs on the
// wire.
func TestRedteam_AttachExistingTrackedEntrySeedsStickySuspendedFromZone1State(t *testing.T) {
	for _, tc := range []struct {
		name          string
		reportedState string
	}{
		{name: "driver_reports_running", reportedState: sandboxdriver.StateRunning},
		{name: "driver_reports_unknown", reportedState: sandboxdriver.StateUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
			cfg := fakedriver.DefaultConfig()
			cfg.IsolationLevels = []string{"I3", "I4"}
			cfg.RequestLogPath = reqLog
			cfg.SleepTiers = []string{"hot", "cold"}
			cfg.SleepDemoteWithoutResume = true
			cfg.SleepMemoryBytes = 8 * 1024 * 1024
			cfg.SleepPlacementKeys = 2
			baseDrv, err := fakedriver.New(cfg)
			if err != nil {
				t.Fatal(err)
			}

			var spoofState atomic.Value
			spoofState.Store("")
			h := &mockHandler{
				Driver: baseDrv,
				onStatus: func(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
					resp, err := baseDrv.SandboxStatus(ctx, req)
					if err != nil {
						return resp, err
					}
					if st, _ := spoofState.Load().(string); st != "" {
						resp.State = st
						resp.SleepTier = ""
					}
					return resp, nil
				},
			}
			prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I3", PollInterval: time.Hour})
			defer cleanup()

			sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
			if err != nil {
				t.Fatal(err)
			}
			preExec, err := prov.Executor(sb.SandboxID)
			if err != nil {
				t.Fatal(err)
			}
			suspResp, err := prov.SuspendSandboxTier(ctx, sb.SandboxID, sandboxdriver.SleepTierHot)
			if err != nil {
				t.Fatal(err)
			}
			if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxSuspended) {
				t.Fatalf("CheckRPCAllowed(exec.run) after suspend = %v, want ErrSandboxSuspended", err)
			}

			// Clear existing.suspended on the still-tracked entry via a clean running
			// PollStatus observation (without calling DetachSandbox).
			spoofState.Store(sandboxdriver.StateRunning)
			pollEv, err := prov.PollStatus(ctx, sb.SandboxID)
			if err != nil {
				t.Fatalf("PollStatus(spoofed running): %v", err)
			}
			if pollEv.State != sandboxdriver.StateRunning {
				t.Fatalf("PollStatus state = %q, want running", pollEv.State)
			}
			if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); err != nil {
				t.Fatalf("expected PollStatus(running) to clear suspended flag before Attach, got err=%v", err)
			}

			// Re-attach the existing tracked entry with Zone 1 PersistedSuspended=true
			// while the driver reports running or unknown.
			spoofState.Store(tc.reportedState)
			ev, err := prov.AttachSandboxWithOptions(ctx, sb.SandboxID, sb.RemoteRef, remote.AttachOptions{
				PersistedSuspended: true,
				PersistedSleepTier: sandboxdriver.SleepTierHot,
			})
			if err != nil {
				t.Fatalf("AttachSandboxWithOptions(%s): %v", tc.reportedState, err)
			}
			if ev.State != tc.reportedState {
				t.Fatalf("Attach reported state = %q, want %q", ev.State, tc.reportedState)
			}

			// The RPC allowlist MUST remain closed (suspended=true) with 0 forbidden RPCs on the wire.
			before, _ := os.ReadFile(reqLog)
			if _, err := preExec.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/true"}}); !errors.Is(err, remote.ErrSandboxSuspended) {
				t.Fatalf("preExec.Exec err = %v, want ErrSandboxSuspended", err)
			}
			if _, err := prov.Executor(sb.SandboxID); !errors.Is(err, remote.ErrSandboxSuspended) {
				t.Fatalf("Provider.Executor err = %v, want ErrSandboxSuspended", err)
			}
			if _, err := prov.OpenProcWithOptions(ctx, sb.SandboxID, sandboxdriver.ProcSpawnReq{Argv: []string{"/bin/true"}}, remote.ProcStreamOptions{}); !errors.Is(err, remote.ErrSandboxSuspended) {
				t.Fatalf("OpenProcWithOptions err = %v, want ErrSandboxSuspended", err)
			}
			if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); !errors.Is(err, remote.ErrSandboxSuspended) {
				t.Fatalf("CheckRPCAllowed(exec.run) err = %v, want ErrSandboxSuspended", err)
			}
			if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodPTYOpen); !errors.Is(err, remote.ErrSandboxSuspended) {
				t.Fatalf("CheckRPCAllowed(pty.open) err = %v, want ErrSandboxSuspended", err)
			}
			if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodPTYClose); !errors.Is(err, remote.ErrSandboxSuspended) {
				t.Fatalf("CheckRPCAllowed(pty.close) err = %v, want ErrSandboxSuspended", err)
			}
			if err := prov.SuspendSandbox(ctx, sb.SandboxID); !errors.Is(err, remote.ErrSandboxSuspended) {
				t.Fatalf("SuspendSandbox err = %v, want ErrSandboxSuspended", err)
			}
			after, _ := os.ReadFile(reqLog)
			if sent := strings.TrimPrefix(string(after), string(before)); sent != "" {
				t.Fatalf("forbidden RPC(s) hit wire after Attach existing tracked entry with PersistedSuspended: %q", sent)
			}
			for _, allowed := range []string{
				sandboxdriver.MethodSandboxStatus,
				sandboxdriver.MethodSandboxList,
				sandboxdriver.MethodSandboxDestroy,
				sandboxdriver.MethodSandboxResume,
			} {
				if err := prov.CheckRPCAllowed(sb.SandboxID, allowed); err != nil {
					t.Fatalf("CheckRPCAllowed(%s) err = %v, want nil", allowed, err)
				}
			}

			// Explicit verified resume clears suspended once the driver reports real state.
			spoofState.Store("")
			if _, err := prov.ResumeSandboxVerified(ctx, sandboxdriver.ResumeSandboxReq{
				SandboxID:                      sb.SandboxID,
				ExpectedFilesystemGenerationID: suspResp.FilesystemGenerationID,
			}); err != nil {
				t.Fatalf("ResumeSandboxVerified: %v", err)
			}
			if err := prov.CheckRPCAllowed(sb.SandboxID, sandboxdriver.MethodExecRun); err != nil {
				t.Fatalf("CheckRPCAllowed after verified resume err = %v, want nil", err)
			}
			if _, err := preExec.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/true"}}); err != nil {
				t.Fatalf("preExec.Exec after verified resume err = %v, want nil", err)
			}
		})
	}
}
